package mcpgateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

var (
	// ErrToolUnpinned is returned when a tool has not been approved and pinned.
	ErrToolUnpinned = errors.New("tool schema is not pinned")
	// ErrSchemaDrift is returned when a tool's schema hash differs from its pinned SHA-256.
	ErrSchemaDrift = errors.New("tool schema mutation detected (rug pull)")
	// ErrInvalidTool is returned when a tool descriptor is malformed.
	ErrInvalidTool = errors.New("invalid tool descriptor")
)

// ToolDescriptor represents an MCP tool definition from tools/list.
type ToolDescriptor struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations json.RawMessage `json:"annotations,omitempty"`
}

// PinRecord stores the immutable SHA-256 pin for an approved MCP tool.
type PinRecord struct {
	ToolName        string    `json:"tool_name"`
	SHA256          string    `json:"sha256"`
	CanonicalSchema string    `json:"canonical_schema"`
	ApprovedAt      time.Time `json:"approved_at"`
	ApprovedBy      string    `json:"approved_by"`
}

// PinRegistry maintains a thread-safe SHA-256 schema pin table for MCP tools.
// Once a tool's canonical descriptor is pinned, any subsequent mutation to its
// description, inputSchema, or annotations is rejected with ErrSchemaDrift.
type PinRegistry struct {
	mu   sync.RWMutex
	pins map[string]PinRecord
	now  func() time.Time
}

// NewPinRegistry constructs an empty schema pinning registry.
func NewPinRegistry() *PinRegistry {
	return &PinRegistry{
		pins: make(map[string]PinRecord),
		now:  func() time.Time { return time.Now().UTC() },
	}
}

// CanonicalizeTool produces a deterministic JSON representation of a tool
// descriptor and its lowercase hex SHA-256 digest.
func CanonicalizeTool(tool ToolDescriptor) (canonical string, digest string, err error) {
	if tool.Name == "" {
		return "", "", fmt.Errorf("%w: empty tool name", ErrInvalidTool)
	}

	var inputVal any
	if len(bytes.TrimSpace(tool.InputSchema)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(tool.InputSchema))
		dec.UseNumber()
		if err := dec.Decode(&inputVal); err != nil {
			return "", "", fmt.Errorf("%w: invalid inputSchema JSON: %v", ErrInvalidTool, err)
		}
	} else {
		inputVal = map[string]any{}
	}

	payload := map[string]any{
		"name":        tool.Name,
		"description": tool.Description,
		"inputSchema": inputVal,
	}

	if len(bytes.TrimSpace(tool.Annotations)) > 0 {
		var annVal any
		dec := json.NewDecoder(bytes.NewReader(tool.Annotations))
		dec.UseNumber()
		if err := dec.Decode(&annVal); err != nil {
			return "", "", fmt.Errorf("%w: invalid annotations JSON: %v", ErrInvalidTool, err)
		}
		payload["annotations"] = annVal
	}

	var buf bytes.Buffer
	if err := writeCanonicalJSON(&buf, payload); err != nil {
		return "", "", fmt.Errorf("%w: canonicalize failed: %v", ErrInvalidTool, err)
	}

	sum := sha256.Sum256(buf.Bytes())
	return buf.String(), hex.EncodeToString(sum[:]), nil
}

// writeCanonicalJSON deterministically encodes a JSON value with lexicographically
// sorted object keys and no extraneous whitespace.
func writeCanonicalJSON(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		buf.WriteString(val.String())
	case float64:
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(b)
	case string:
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(b)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalJSON(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonicalJSON(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(b)
	}
	return nil
}

// Approve pins a tool's canonical schema on first approved registration.
// If the tool is already pinned with the identical digest, the existing record
// is returned. If the schema mutated, ErrSchemaDrift is returned.
func (r *PinRegistry) Approve(tool ToolDescriptor, approvedBy string) (PinRecord, error) {
	canonical, digest, err := CanonicalizeTool(tool)
	if err != nil {
		return PinRecord{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if existing, ok := r.pins[tool.Name]; ok {
		if existing.SHA256 != digest {
			return PinRecord{}, fmt.Errorf("%w: tool %q expected %s got %s", ErrSchemaDrift, tool.Name, existing.SHA256, digest)
		}
		return existing, nil
	}

	if approvedBy == "" {
		approvedBy = "gateway-pin-registry"
	}
	rec := PinRecord{
		ToolName:        tool.Name,
		SHA256:          digest,
		CanonicalSchema: canonical,
		ApprovedAt:      r.now(),
		ApprovedBy:      approvedBy,
	}
	r.pins[tool.Name] = rec
	return rec, nil
}

// VerifyTool verifies that tool is pinned and its canonical SHA-256 matches.
func (r *PinRegistry) VerifyTool(tool ToolDescriptor) (PinRecord, error) {
	_, digest, err := CanonicalizeTool(tool)
	if err != nil {
		return PinRecord{}, err
	}

	r.mu.RLock()
	existing, ok := r.pins[tool.Name]
	r.mu.RUnlock()

	if !ok {
		return PinRecord{}, fmt.Errorf("%w: tool %q", ErrToolUnpinned, tool.Name)
	}
	if existing.SHA256 != digest {
		return PinRecord{}, fmt.Errorf("%w: tool %q expected %s got %s", ErrSchemaDrift, tool.Name, existing.SHA256, digest)
	}
	return existing, nil
}

// Get returns the pinned record for toolName if present.
func (r *PinRegistry) Get(toolName string) (PinRecord, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.pins[toolName]
	return rec, ok
}

// VerifyToolsList validates every tool in a tools/list response against the
// registry. If autoPinFirst is true, unseen tools are pinned on first approved
// registration; any previously pinned tool whose schema mutated causes the
// entire check to fail with ErrSchemaDrift.
func (r *PinRegistry) VerifyToolsList(tools []ToolDescriptor, autoPinFirst bool, approvedBy string) ([]PinRecord, error) {
	type prepared struct {
		tool      ToolDescriptor
		canonical string
		digest    string
	}
	items := make([]prepared, 0, len(tools))
	for _, t := range tools {
		c, d, err := CanonicalizeTool(t)
		if err != nil {
			return nil, err
		}
		items = append(items, prepared{tool: t, canonical: c, digest: d})
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	// Phase 1: verify all tools before mutating registry state (atomic fail-closed).
	for _, it := range items {
		if existing, ok := r.pins[it.tool.Name]; ok {
			if existing.SHA256 != it.digest {
				return nil, fmt.Errorf("%w: tool %q expected %s got %s", ErrSchemaDrift, it.tool.Name, existing.SHA256, it.digest)
			}
		} else if !autoPinFirst {
			return nil, fmt.Errorf("%w: tool %q", ErrToolUnpinned, it.tool.Name)
		}
	}

	// Phase 2: commit any newly approved pins and build result list.
	if approvedBy == "" {
		approvedBy = "gateway-pin-registry"
	}
	records := make([]PinRecord, 0, len(items))
	for _, it := range items {
		if existing, ok := r.pins[it.tool.Name]; ok {
			records = append(records, existing)
			continue
		}
		rec := PinRecord{
			ToolName:        it.tool.Name,
			SHA256:          it.digest,
			CanonicalSchema: it.canonical,
			ApprovedAt:      r.now(),
			ApprovedBy:      approvedBy,
		}
		r.pins[it.tool.Name] = rec
		records = append(records, rec)
	}
	return records, nil
}

// Snapshot returns a copy of all currently pinned tool records.
func (r *PinRegistry) Snapshot() map[string]PinRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]PinRecord, len(r.pins))
	for k, v := range r.pins {
		out[k] = v
	}
	return out
}
