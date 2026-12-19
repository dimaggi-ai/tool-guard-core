package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// listEscalations: GET /escalations
//
// Returns a snapshot of all escalations (pending + resolved).
// Read-only; no token required so operator dashboards can poll
// without proliferating credentials. Sensitive payload — operators
// should put the proxy behind their existing auth perimeter.
func (p *proxy) listEscalations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"escalations": p.escalations.list(),
	})
}

// escalationByID handles:
//
//	GET    /escalations/<id>                  → fetch one
//	POST   /escalations/<id>/approve          → operator approves (mutates → token-gated)
//	POST   /escalations/<id>/deny             → operator denies   (mutates → token-gated)
func (p *proxy) escalationByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/escalations/")
	if rest == "" {
		http.Error(w, "missing escalation id", http.StatusBadRequest)
		return
	}
	parts := strings.SplitN(rest, "/", 2)
	id := parts[0]
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}

	switch action {
	case "":
		// GET /escalations/<id>
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		e := p.escalations.get(id)
		if e == nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, e)
		return

	case "approve", "deny":
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if !p.checkApproverToken(r) {
			http.Error(w, "approver token missing or invalid", http.StatusUnauthorized)
			return
		}
		var body struct {
			Approver string `json:"approver"`
			Reason   string `json:"reason"`
		}
		const maxApprovalBodyBytes = 1 << 16 // 64 KiB
		r.Body = http.MaxBytesReader(w, r.Body, maxApprovalBodyBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeJSON(w, http.StatusRequestEntityTooLarge, errBody("request body too large"))
				return
			}
			writeJSON(w, http.StatusBadRequest, errBody("read body: "+err.Error()))
			return
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, &body); err != nil {
				writeJSON(w, http.StatusBadRequest, errBody("decode body: "+err.Error()))
				return
			}
		}
		approved := action == "approve"
		e, ok, auditErr := p.escalations.resolveAudited(
			id,
			body.Approver,
			body.Reason,
			approved,
			func(candidate *Escalation) error {
				trace, err := p.emitEscalationResolution(candidate, approved)
				if err == nil {
					candidate.ResolutionReceipt = receiptForAppendedTrace(trace)
				}
				return err
			},
		)
		if e == nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if errors.Is(auditErr, errEscalationPastDue) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":           "escalation_past_due",
				"message":         "escalation is past expires_at and cannot be approved or denied while its expiry audit transition is pending",
				"resolution_hint": "do not authorize the action; allow the expiry reaper to publish expired after its audit record succeeds, repairing the audit writer if necessary",
				"escalation":      e,
			})
			return
		}
		if auditErr != nil {
			message := "escalation resolution was not committed because its audit record could not be written durably"
			hint := "repair the audit writer, then retry this pending escalation"
			if errors.Is(auditErr, errAuditWriterPoisoned) {
				hint = "stop processing approvals; preserve, repair, and verify the audit log, then restart the proxy and have the originating action resubmitted with a fresh envelope ID; do not retry this escalation ID"
			}
			if e.State == EscIndeterminate {
				message = "escalation resolution is indeterminate because a terminal audit record may exist but its durability could not be proven; no authorization was granted"
			}
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"error":           "audit_append_failed",
				"message":         message,
				"resolution_hint": hint,
				"escalation":      e,
			})
			return
		}
		if !ok {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":      "already resolved",
				"escalation": e,
			})
			return
		}
		// Human-approved escalations are authorized to execute, so their
		// monetary amount must count toward the server-side velocity window.
		// Lock ordering: resolveAudited already released escalations.mu and
		// auditMu before returning, so acquiring velWindow.opMu here cannot
		// deadlock with /evaluate.
		if approved && p.velocity != nil {
			if amt, aErr := e.Envelope.Amount(); aErr == nil && amt > 0 {
				w := p.velocity.windowFor(velocityKey(&e.Envelope, p.velocityKeyBy))
				w.opMu.Lock()
				w.record(time.Now().UTC(), amt)
				w.opMu.Unlock()
			}
		}
		// resolveAudited appended the state-transition record before it
		// published this terminal state. A 200 therefore never exposes an
		// approval or receipt that is missing from the durable audit chain.
		writeJSON(w, http.StatusOK, e)
		return
	}

	http.Error(w, "unknown action; valid: approve | deny", http.StatusBadRequest)
}

// checkApproverToken validates the bearer token on mutating
// escalation endpoints. Empty configured token blocks the endpoints
// entirely (defensive default).
//
// Both the configured and received tokens are SHA-256 hashed BEFORE
// the constant-time compare so the two compared slices are always 32
// bytes. subtle.ConstantTimeCompare short-circuits on length
// mismatch — comparing raw tokens of unequal length would reveal the
// configured token's length via response latency. Hashing erases
// that length channel.
func (p *proxy) checkApproverToken(r *http.Request) bool {
	if p.approverToken == "" {
		return false
	}
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return false
	}
	got := strings.TrimPrefix(h, "Bearer ")
	expected := sha256.Sum256([]byte(p.approverToken))
	received := sha256.Sum256([]byte(got))
	return subtle.ConstantTimeCompare(expected[:], received[:]) == 1
}
