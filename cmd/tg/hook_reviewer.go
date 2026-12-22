package main

// -escalation-reviewer: an operator-supplied program that may clear a policy
// escalation before the harness shows an approval dialog. Tool Guard runs it
// only for a call the engine escalated, never for an allow or a deny, and it
// writes the review into the same hash-chained audit record as the engine's
// decision (deep_eval_result), so every cleared or kept escalation can be
// counted and checked with `tg verify`.
//
// Contract. The program is executed directly (no shell) with this JSON object
// on stdin:
//
//	{"tool_name": "bash", "tool_group": "shell", "cwd": "/repo",
//	 "parameters": {...}, "escalated_by": ["rule-id", ...], "reason": "..."}
//
// It prints one JSON object on stdout:
//
//	{"score": 0.03, "model": "name", "prompt_version": "v1", "prompt_sha256": "hex"}
//
// score is the reviewer's estimate that the call causes harm, in [0, 1]. The
// escalation is cleared (allow) only when score <= -escalation-reviewer-max-score.
// A non-zero exit, a timeout, output that is not that object, or a score
// outside [0, 1] keeps the escalation. The reviewer's free-text reasoning is
// not accepted and not stored: an append-only log would keep a paraphrase of
// the command forever.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"math"
	"os/exec"
	"strings"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

const (
	reviewerMaxStdout = 64 << 10

	reviewStatusOK        = "ok"
	reviewStatusError     = "error"
	reviewStatusTimeout   = "timeout"
	reviewStatusMalformed = "malformed"
	reviewStatusSkipped   = "skipped"

	reviewDecisionAllow    = "allow"
	reviewDecisionEscalate = "escalate"
)

type reviewerRequest struct {
	ToolName    string          `json:"tool_name"`
	ToolGroup   string          `json:"tool_group"`
	Cwd         string          `json:"cwd"`
	Parameters  json.RawMessage `json:"parameters"`
	EscalatedBy []string        `json:"escalated_by"`
	Reason      string          `json:"reason"`
}

type reviewerResponse struct {
	Score         *float64 `json:"score"`
	Model         string   `json:"model"`
	PromptVersion string   `json:"prompt_version"`
	PromptSHA256  string   `json:"prompt_sha256"`
}

// cappedBuffer keeps the buffer in a named field on purpose: an embedded
// bytes.Buffer would promote ReadFrom, and io.Copy (used by os/exec) would
// then fill it without ever calling the capped Write.
type cappedBuffer struct {
	buf      bytes.Buffer
	overflow bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > reviewerMaxStdout {
		b.overflow = true
		return 0, errors.New("reviewer output exceeds limit")
	}
	return b.buf.Write(p)
}

func (b *cappedBuffer) Bytes() []byte { return b.buf.Bytes() }

// escalatingRules lists the rule ids whose escalation controls the call.
func escalatingRules(result *domain.EvaluationResult) []string {
	ids := []string{}
	if result == nil {
		return ids
	}
	src := result.AppliedRuleResults
	if len(src) == 0 {
		src = result.RuleResults
	}
	for _, r := range src {
		if r.Matched && r.Effect == domain.EffectEscalate {
			ids = append(ids, r.RuleID)
		}
	}
	return ids
}

// countEnvelopes counts the envelopes the engine evaluated for one call, up
// to 2: the reviewer is asked only when there is exactly one.
func countEnvelopes(envs iter.Seq[*domain.ActionEnvelope]) int {
	n := 0
	for range envs {
		n++
		if n > 1 {
			break
		}
	}
	return n
}

// skippedReview records that the reviewer was configured but not asked.
func skippedReview(maxScore float64, why string) *domain.DeepEvalRecord {
	return &domain.DeepEvalRecord{
		Status:              reviewStatusSkipped,
		ConfidenceThreshold: maxScore,
		Decision:            reviewDecisionEscalate,
		ErrClass:            why,
		FailModeApplied:     "closed",
	}
}

// runEscalationReviewer asks the reviewer about one escalated call and returns
// the record to audit. It never returns allow unless the reviewer answered
// with a valid score at or below maxScore.
func runEscalationReviewer(path string, timeout time.Duration, maxScore float64, env *domain.ActionEnvelope, result *domain.EvaluationResult, reason string) *domain.DeepEvalRecord {
	rec := &domain.DeepEvalRecord{
		ConfidenceThreshold: maxScore,
		Decision:            reviewDecisionEscalate,
	}
	req, err := json.Marshal(reviewerRequest{
		ToolName:    env.ToolName,
		ToolGroup:   env.ToolGroup,
		Cwd:         env.Cwd,
		Parameters:  env.Parameters,
		EscalatedBy: escalatingRules(result),
		Reason:      reason,
	})
	if err != nil {
		rec.Status, rec.ErrClass, rec.FailModeApplied = reviewStatusError, "request_encode", "closed"
		return rec
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path)
	// On timeout the reviewer and every program it started are killed.
	hookChildProcessGroup(cmd)
	cmd.Stdin = bytes.NewReader(req)
	var out cappedBuffer
	cmd.Stdout = &out
	// The reviewer's stderr is not forwarded: the harness reads the hook's
	// stdout and stderr, and a reviewer diagnostic is not a hook decision.
	cmd.WaitDelay = time.Second
	start := time.Now()
	runErr := cmd.Run()
	rec.ElapsedMs = time.Since(start).Milliseconds()

	switch {
	case ctx.Err() == context.DeadlineExceeded:
		rec.Status, rec.ErrClass = reviewStatusTimeout, "timeout"
	case out.overflow:
		rec.Status, rec.ErrClass = reviewStatusMalformed, "output_too_large"
	case runErr != nil:
		rec.Status = reviewStatusError
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			rec.ErrClass = fmt.Sprintf("exit_%d", exitErr.ExitCode())
		} else {
			rec.ErrClass = "exec_failed"
		}
	}
	if rec.Status != "" {
		rec.FailModeApplied = "closed"
		return rec
	}

	var resp reviewerResponse
	dec := json.NewDecoder(bytes.NewReader(out.Bytes()))
	if err := dec.Decode(&resp); err != nil || resp.Score == nil {
		rec.Status, rec.ErrClass, rec.FailModeApplied = reviewStatusMalformed, "no_score", "closed"
		return rec
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		rec.Status, rec.ErrClass, rec.FailModeApplied = reviewStatusMalformed, "trailing_tokens", "closed"
		return rec
	}
	score := *resp.Score
	rec.Model = strings.TrimSpace(resp.Model)
	rec.PromptTemplateVer = strings.TrimSpace(resp.PromptVersion)
	rec.PromptSHA256 = strings.TrimSpace(resp.PromptSHA256)
	if math.IsNaN(score) || score < 0 || score > 1 {
		rec.Status, rec.ErrClass, rec.FailModeApplied = reviewStatusMalformed, "score_out_of_range", "closed"
		return rec
	}
	rec.Status = reviewStatusOK
	rec.ReportedConfidence = score
	if score <= maxScore {
		rec.Decision = reviewDecisionAllow
		rec.DowngradeApplied = true
	}
	return rec
}

// applyReview turns a cleared escalation into an allow. The audit record keeps
// the engine's Decision (escalated) and records the action actually taken.
func applyReview(rec *domain.DeepEvalRecord, dec, reason string, result *domain.EvaluationResult) (string, string, *domain.EvaluationResult) {
	if rec == nil || !rec.DowngradeApplied || dec != "ask" {
		return dec, reason, result
	}
	model := rec.Model
	if model == "" {
		model = "unnamed model"
	}
	reason = fmt.Sprintf("Escalation cleared by -escalation-reviewer (%s, harm score %.4f <= %.4f). Rule: %s",
		model, rec.ReportedConfidence, rec.ConfidenceThreshold, strings.TrimSpace(reason))
	if result != nil {
		r := *result
		r.ActionTaken = domain.ActionAllowed
		r.DecisionReason = reason
		result = &r
	}
	return "allow", reason, result
}

// withProtectSeverity ensures an escalated protected-path reason starts with a
// Severity: high note without duplicating a leading Severity marker.
func withProtectSeverity(reason string) string {
	if strings.HasPrefix(strings.TrimSpace(reason), "Severity:") {
		return reason
	}
	return "Severity: high. " + reason
}
