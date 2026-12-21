package mcpgateway

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DecisionAllow permits dispatch to the upstream MCP tool.
	DecisionAllow = "ALLOW"
	// DecisionDeny blocks dispatch to the upstream MCP tool.
	DecisionDeny = "DENY"

	// GenesisHash is the 64-zero PrevHash of the first receipt in an audit chain.
	GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"
)

var (
	// ErrNonFiniteNumber is returned when any numeric value or numeric string is NaN or Inf (NEON-001).
	ErrNonFiniteNumber = errors.New("non-finite numeric parameter rejected (NEON-001)")
	// ErrAuditWriteFailed is returned when writing the tamper-evident audit receipt fails.
	ErrAuditWriteFailed = errors.New("audit receipt write failed (fail-closed)")
	// ErrAuditChainBroken is returned when hash-chain verification detects tampering or corruption.
	ErrAuditChainBroken = errors.New("audit hash chain verification failed")
)

// ToolPolicy defines fail-closed authorization and irreversibility constraints for one MCP tool.
type ToolPolicy struct {
	Allowed          bool     `json:"allowed"`
	Irreversible     bool     `json:"irreversible,omitempty"`
	RequiredScopes   []string `json:"required_scopes,omitempty"`
	MaxArgumentBytes int      `json:"max_argument_bytes,omitempty"`
}

// PolicyConfig configures the fail-closed PolicyEvaluator.
type PolicyConfig struct {
	// DefaultAllow is intentionally omitted; unknown tools always fail closed (DENY).
	Tools            map[string]ToolPolicy `json:"tools"`
	MaxArgumentBytes int                   `json:"max_argument_bytes,omitempty"`
}

// PolicyRequest captures the inputs to a fail-closed policy evaluation.
type PolicyRequest struct {
	ToolName      string
	Subject       string
	Scopes        []string
	Arguments     json.RawMessage
	HumanApproved bool
}

// PolicyDecision is the deterministic outcome of PolicyEvaluator.Evaluate.
type PolicyDecision struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
	Code     string `json:"code"`
}

// PolicyEvaluator enforces fail-closed tool authorization, NEON-001 finite numeric
// validation, argument bounds, and irreversibility gates.
type PolicyEvaluator struct {
	cfg PolicyConfig
}

// NewPolicyEvaluator constructs a fail-closed PolicyEvaluator.
func NewPolicyEvaluator(cfg PolicyConfig) *PolicyEvaluator {
	toolsCopy := make(map[string]ToolPolicy, len(cfg.Tools))
	for k, v := range cfg.Tools {
		v.RequiredScopes = slices.Clone(v.RequiredScopes)
		toolsCopy[k] = v
	}
	maxBytes := cfg.MaxArgumentBytes
	if maxBytes <= 0 {
		maxBytes = 1 << 20 // 1 MiB default cap
	}
	return &PolicyEvaluator{
		cfg: PolicyConfig{
			Tools:            toolsCopy,
			MaxArgumentBytes: maxBytes,
		},
	}
}

// Evaluate deterministically evaluates a tool call under fail-closed semantics.
func (e *PolicyEvaluator) Evaluate(req PolicyRequest) PolicyDecision {
	if req.ToolName == "" {
		return PolicyDecision{Decision: DecisionDeny, Code: "empty_tool_name", Reason: "tool name is required"}
	}

	// 1. Argument size bound check.
	maxBytes := e.cfg.MaxArgumentBytes
	tp, ok := e.cfg.Tools[req.ToolName]
	if ok && tp.MaxArgumentBytes > 0 && tp.MaxArgumentBytes < maxBytes {
		maxBytes = tp.MaxArgumentBytes
	}
	if len(req.Arguments) > maxBytes {
		return PolicyDecision{
			Decision: DecisionDeny,
			Code:     "arguments_too_large",
			Reason:   fmt.Sprintf("arguments size %d exceeds limit %d", len(req.Arguments), maxBytes),
		}
	}

	// 2. NEON-001: Reject NaN / Inf floats, overflowing JSON numbers, and "NaN"/"Inf" numeric strings.
	if len(bytes.TrimSpace(req.Arguments)) > 0 {
		if err := ValidateFiniteJSON(req.Arguments); err != nil {
			return PolicyDecision{
				Decision: DecisionDeny,
				Code:     "non_finite_numeric",
				Reason:   err.Error(),
			}
		}
	}

	// 3. Fail-closed tool allowlist check.
	if !ok || !tp.Allowed {
		return PolicyDecision{
			Decision: DecisionDeny,
			Code:     "tool_not_allowed",
			Reason:   fmt.Sprintf("tool %q is not explicitly allowed by policy", req.ToolName),
		}
	}

	// 4. Per-tool OAuth 2.1 scope check.
	for _, scope := range tp.RequiredScopes {
		if !slices.Contains(req.Scopes, scope) {
			return PolicyDecision{
				Decision: DecisionDeny,
				Code:     "insufficient_tool_scope",
				Reason:   fmt.Sprintf("tool %q requires scope %q", req.ToolName, scope),
			}
		}
	}

	// 5. Irreversibility gate: irreversible actions require explicit human approval.
	if tp.Irreversible && !req.HumanApproved {
		return PolicyDecision{
			Decision: DecisionDeny,
			Code:     "irreversible_requires_human_approval",
			Reason:   fmt.Sprintf("irreversible tool %q requires explicit human approval", req.ToolName),
		}
	}

	return PolicyDecision{
		Decision: DecisionAllow,
		Code:     "policy_allowed",
		Reason:   "authorized by fail-closed policy",
	}
}

// ValidateFiniteJSON decodes raw JSON with UseNumber and recursively verifies
// that no number or string encodes NaN or +/-Inf (NEON-001).
func ValidateFiniteJSON(raw json.RawMessage) error {
	var val any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&val); err != nil {
		return fmt.Errorf("%w: invalid JSON arguments: %v", ErrNonFiniteNumber, err)
	}
	return ValidateFiniteValues("arguments", val)
}

// ValidateFiniteValues recursively checks decoded Go values for NaN / Inf.
func ValidateFiniteValues(path string, v any) error {
	switch val := v.(type) {
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return fmt.Errorf("%w at %s: non-finite float %v", ErrNonFiniteNumber, path, val)
		}
	case float32:
		f := float64(val)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("%w at %s: non-finite float32 %v", ErrNonFiniteNumber, path, val)
		}
	case json.Number:
		f, err := strconv.ParseFloat(val.String(), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("%w at %s: non-finite json.Number %q", ErrNonFiniteNumber, path, val.String())
		}
	case string:
		if isNonFiniteString(val) {
			return fmt.Errorf("%w at %s: non-finite numeric string %q", ErrNonFiniteNumber, path, val)
		}
	case []any:
		for i, elem := range val {
			if err := ValidateFiniteValues(fmt.Sprintf("%s[%d]", path, i), elem); err != nil {
				return err
			}
		}
	case map[string]any:
		for k, elem := range val {
			if err := ValidateFiniteValues(path+"."+k, elem); err != nil {
				return err
			}
		}
	}
	return nil
}

func isNonFiniteString(s string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(s))
	switch trimmed {
	case "nan", "+nan", "-nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity":
		return true
	default:
		return false
	}
}

// AuditEntry contains the caller-supplied fields recorded in an AuditReceipt.
type AuditEntry struct {
	RequestID    string
	Method       string
	ToolName     string
	Subject      string
	Decision     string
	Reason       string
	SchemaSHA256 string
	ArgsSHA256   string
}

// AuditReceipt is a single tamper-evident, SHA-256 hash-chained JSONL audit record.
type AuditReceipt struct {
	Sequence     uint64 `json:"seq"`
	Timestamp    string `json:"timestamp"`
	RequestID    string `json:"request_id"`
	Method       string `json:"method"`
	ToolName     string `json:"tool_name,omitempty"`
	Subject      string `json:"subject,omitempty"`
	Decision     string `json:"decision"`
	Reason       string `json:"reason"`
	SchemaSHA256 string `json:"schema_sha256,omitempty"`
	ArgsSHA256   string `json:"args_sha256,omitempty"`
	PrevHash     string `json:"prev_hash"`
	ReceiptHash  string `json:"receipt_hash"`
}

// ComputeReceiptHash deterministically computes the SHA-256 digest of a receipt's
// canonical content (all fields except ReceiptHash).
func ComputeReceiptHash(r AuditReceipt) (string, error) {
	unsigned := struct {
		Sequence     uint64 `json:"seq"`
		Timestamp    string `json:"timestamp"`
		RequestID    string `json:"request_id"`
		Method       string `json:"method"`
		ToolName     string `json:"tool_name,omitempty"`
		Subject      string `json:"subject,omitempty"`
		Decision     string `json:"decision"`
		Reason       string `json:"reason"`
		SchemaSHA256 string `json:"schema_sha256,omitempty"`
		ArgsSHA256   string `json:"args_sha256,omitempty"`
		PrevHash     string `json:"prev_hash"`
	}{
		Sequence:     r.Sequence,
		Timestamp:    r.Timestamp,
		RequestID:    r.RequestID,
		Method:       r.Method,
		ToolName:     r.ToolName,
		Subject:      r.Subject,
		Decision:     r.Decision,
		Reason:       r.Reason,
		SchemaSHA256: r.SchemaSHA256,
		ArgsSHA256:   r.ArgsSHA256,
		PrevHash:     r.PrevHash,
	}
	b, err := json.Marshal(unsigned)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// SHA256Hex returns the lowercase hex SHA-256 digest of b.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type syncer interface {
	Sync() error
}

// AuditLogger appends SHA-256 hash-chained JSONL receipts to an io.Writer.
// Every write is serialized; if the underlying writer fails, sequence and
// chain head do NOT advance and ErrAuditWriteFailed is returned so callers
// fail closed.
type AuditLogger struct {
	mu       sync.Mutex
	w        io.Writer
	seq      uint64
	lastHash string
	now      func() time.Time
}

// NewAuditLogger creates a new hash-chained AuditLogger writing JSONL to w.
func NewAuditLogger(w io.Writer) *AuditLogger {
	return &AuditLogger{
		w:        w,
		seq:      0,
		lastHash: GenesisHash,
		now:      func() time.Time { return time.Now().UTC() },
	}
}

// Append writes a new hash-chained receipt to the underlying writer.
func (l *AuditLogger) Append(entry AuditEntry) (AuditReceipt, error) {
	if l == nil || l.w == nil {
		return AuditReceipt{}, fmt.Errorf("%w: audit writer is nil", ErrAuditWriteFailed)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	nextSeq := l.seq + 1
	rec := AuditReceipt{
		Sequence:     nextSeq,
		Timestamp:    l.now().Format(time.RFC3339Nano),
		RequestID:    entry.RequestID,
		Method:       entry.Method,
		ToolName:     entry.ToolName,
		Subject:      entry.Subject,
		Decision:     entry.Decision,
		Reason:       entry.Reason,
		SchemaSHA256: entry.SchemaSHA256,
		ArgsSHA256:   entry.ArgsSHA256,
		PrevHash:     l.lastHash,
	}

	h, err := ComputeReceiptHash(rec)
	if err != nil {
		return AuditReceipt{}, fmt.Errorf("%w: hash compute failed: %v", ErrAuditWriteFailed, err)
	}
	rec.ReceiptHash = h

	line, err := json.Marshal(rec)
	if err != nil {
		return AuditReceipt{}, fmt.Errorf("%w: marshal failed: %v", ErrAuditWriteFailed, err)
	}
	line = append(line, '\n')

	n, err := l.w.Write(line)
	if err != nil || n != len(line) {
		return AuditReceipt{}, fmt.Errorf("%w: %v", ErrAuditWriteFailed, err)
	}
	if s, ok := l.w.(syncer); ok {
		if err := s.Sync(); err != nil {
			return AuditReceipt{}, fmt.Errorf("%w: sync failed: %v", ErrAuditWriteFailed, err)
		}
	}

	l.seq = nextSeq
	l.lastHash = rec.ReceiptHash
	return rec, nil
}

// VerifyAuditChain reads JSONL audit receipts from r and verifies sequence
// monotonicity, PrevHash linkage from GenesisHash, and every ReceiptHash.
func VerifyAuditChain(r io.Reader) (int, error) {
	sc := bufio.NewScanner(r)
	// Support large audit lines up to 4 MiB.
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	expectedSeq := uint64(1)
	expectedPrev := GenesisHash
	count := 0

	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec AuditReceipt
		if err := json.Unmarshal(line, &rec); err != nil {
			return count, fmt.Errorf("%w: line %d invalid JSON: %v", ErrAuditChainBroken, expectedSeq, err)
		}
		if rec.Sequence != expectedSeq {
			return count, fmt.Errorf("%w: expected seq %d got %d", ErrAuditChainBroken, expectedSeq, rec.Sequence)
		}
		if rec.PrevHash != expectedPrev {
			return count, fmt.Errorf("%w: seq %d prev_hash mismatch (expected %s got %s)", ErrAuditChainBroken, rec.Sequence, expectedPrev, rec.PrevHash)
		}
		computed, err := ComputeReceiptHash(rec)
		if err != nil {
			return count, fmt.Errorf("%w: seq %d hash error: %v", ErrAuditChainBroken, rec.Sequence, err)
		}
		if computed != rec.ReceiptHash {
			return count, fmt.Errorf("%w: seq %d receipt_hash mismatch (expected %s got %s)", ErrAuditChainBroken, rec.Sequence, computed, rec.ReceiptHash)
		}
		expectedPrev = rec.ReceiptHash
		expectedSeq++
		count++
	}
	if err := sc.Err(); err != nil {
		return count, fmt.Errorf("%w: scan error: %v", ErrAuditChainBroken, err)
	}
	return count, nil
}
