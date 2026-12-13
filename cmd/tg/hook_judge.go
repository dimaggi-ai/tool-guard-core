package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
	"github.com/dimaggi-ai/tool-guard-core/pkg/engine"
)

// Judge input key.
//
// Each llm_classify judge record carries HMAC-SHA256(key, judged input)
// instead of the input. tg hook keeps the secret the key comes from next to
// its audit log, in <audit-log>.judge-key (32 random bytes, hex, mode 0600),
// created on first use. The key for one policy set is
// HMAC-SHA256(secret, judgeKeyLabel || policy_set_hash), so the same input
// hashes differently under two policy sets and the hash is stable across
// restarts while the secret and the policy set are unchanged. See
// docs/audit-export.md for rotation.

const (
	judgeKeySuffix = ".judge-key"
	judgeKeyLabel  = "tool-guard judge input key v1\x00"
	judgeKeyBytes  = 32
)

// judgeKeyPath is the secret file of the audit log at auditLog.
func judgeKeyPath(auditLog string) string { return auditLog + judgeKeySuffix }

// loadOrCreateJudgeSecret reads the judge key secret of auditLog, creating
// it when it does not exist. Concurrent hooks race safely: each writes a
// private temporary file and links it into place; a hook that loses the
// race reads the winner's file, which is complete because a link only ever
// names a fully written file.
func loadOrCreateJudgeSecret(auditLog string) ([]byte, error) {
	path := judgeKeyPath(auditLog)
	if secret, err := readJudgeSecret(path); err == nil {
		return secret, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// The files written here sit in the audit directory, which the checks
	// of the call look at: once they are written (and the temporary one
	// removed), the file lookups the process remembered are out of date.
	defer engine.ForgetFileLookups()
	secret := make([]byte, judgeKeyBytes)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("judge key: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return nil, fmt.Errorf("judge key: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("judge key: %w", err)
	}
	if _, err := tmp.WriteString(hex.EncodeToString(secret) + "\n"); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("judge key: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("judge key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("judge key: %w", err)
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return readJudgeSecret(path)
		}
		return nil, fmt.Errorf("judge key: %w", err)
	}
	return secret, nil
}

func readJudgeSecret(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	secret, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(secret) != judgeKeyBytes {
		return nil, fmt.Errorf("judge key %s: want %d bytes as hex", path, judgeKeyBytes)
	}
	return secret, nil
}

// deriveJudgeInputKey is the judge input key for one policy set.
func deriveJudgeInputKey(secret []byte, policySetHash string) []byte {
	if len(secret) == 0 {
		return nil
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(judgeKeyLabel))
	mac.Write([]byte(policySetHash))
	return mac.Sum(nil)
}

// judgeReason is the agent-facing reason when the rule that controls a
// denial or an escalation fired because of an llm_classify judge call. An
// outage reads differently from a verdict, and both keep the rule id.
func judgeReason(r *domain.EvaluationResult) (string, bool) {
	if r == nil || len(r.JudgeEvaluations) == 0 {
		return "", false
	}
	if r.ActionTaken != domain.ActionDenied && r.ActionTaken != domain.ActionEscalated {
		return "", false
	}
	results := r.AppliedRuleResults
	citation := r.AppliedPrimaryCitation
	if len(results) == 0 {
		results, citation = r.RuleResults, r.PrimaryCitation
	}
	rule, ok := controllingRule(results, citation)
	if !ok {
		return "", false
	}
	for _, j := range r.JudgeEvaluations {
		if !j.Fired || j.RuleID != rule.RuleID || j.PolicyID != rule.PolicyID || j.PolicyVersion != rule.PolicyVersion {
			continue
		}
		return rule.RuleID + ": " + judgeObjection(j, rule.Citation), true
	}
	return "", false
}

// controllingRule is the matched rule whose citation is the primary one,
// or else the first matched rule of the highest effect severity.
func controllingRule(results []domain.RuleResult, citation *domain.Citation) (domain.RuleResult, bool) {
	if citation != nil {
		for _, rr := range results {
			if rr.Matched && rr.Citation == *citation {
				return rr, true
			}
		}
	}
	best, found := domain.RuleResult{}, false
	for _, rr := range results {
		if rr.Matched && (!found || domain.EffectSeverity(rr.Effect) > domain.EffectSeverity(best.Effect)) {
			best, found = rr, true
		}
	}
	return best, found
}

func judgeObjection(j domain.JudgeRecord, c domain.Citation) string {
	switch {
	case j.Status == domain.JudgeStatusOK && j.Verdict == domain.JudgeVerdictForbidden:
		s := fmt.Sprintf("the policy judge classified this as %s (confidence %.2f)", j.Category, j.Confidence)
		if ex := strings.TrimSpace(c.Excerpt); ex != "" && !citationQuotesLegislation(c) {
			s += ". " + ex
		}
		return s
	case j.Status == domain.JudgeStatusOK:
		if j.Category != "" {
			return fmt.Sprintf("the policy judge answered %s with confidence %.2f, below its confidence floor; failing closed", j.Category, j.Confidence)
		}
		return fmt.Sprintf("the policy judge answered with confidence %.2f, below its confidence floor; failing closed", j.Confidence)
	case j.Status == domain.JudgeStatusUnavailable || j.Status == domain.JudgeStatusTimeout:
		return fmt.Sprintf("Tool Guard could not reach the policy judge (%s); failing closed", j.Status)
	case j.Status == domain.JudgeStatusRefused:
		return "the policy judge declined to classify this call (refused); failing closed"
	case j.ErrClass == "input_missing" || j.ErrClass == "input_not_string":
		return "the call has no text for the policy judge to classify (malformed); failing closed"
	default:
		return fmt.Sprintf("the policy judge's answer could not be read (%s); failing closed", j.Status)
	}
}
