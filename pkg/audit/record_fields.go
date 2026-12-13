package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// The verifier decodes a record with encoding/json, which keeps the last of
// two equal keys, matches keys case-insensitively and ignores keys it does
// not know. Another reader of the same line (jq, a SIEM, Python) can keep the
// first key, match case-sensitively, or show an unknown key. These helpers
// make the verifier see what those readers see: duplicate keys fail every
// version, v3 records must contain exactly the fields a v3 writer emits, and
// v1/v2 records report the fields their hash does not cover.

// traceRecordKeys is every top-level JSON key a DecisionTrace record can have.
var traceRecordKeys = func() map[string]bool {
	keys := make(map[string]bool)
	typ := reflect.TypeOf(domain.DecisionTrace{})
	for i := 0; i < typ.NumField(); i++ {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			keys[name] = true
		}
	}
	return keys
}()

// hashedRecordKeysV1 lists the top-level record keys the v1 projection
// commits. A key the record carries that is not listed here (or in the v2
// list for a v2 record) has a value the trace hash does not cover.
var hashedRecordKeysV1 = map[string]bool{
	"_canonical_v": true, "trace_id": true, "timestamp": true, "org_id": true, "envelope_id": true,
	"agent_id": true, "agent_version": true, "session_id": true, "turn_number": true,
	"tool_name": true, "tool_group": true, "amount": true,
	"decision": true, "action_taken": true, "decision_reason": true, "mode": true,
	"policies_matched": true, "rules_evaluated": true, "rules_triggered": true, "rule_results": true,
	"is_near_miss": true, "escalated_to": true,
	"trace_hash": true, "previous_trace_hash": true, "signed_by": true,
	"evaluation_duration_ms": true, "deep_eval_result": true,
}

var hashedRecordKeysV2 = func() map[string]bool {
	keys := make(map[string]bool, len(hashedRecordKeysV1)+8)
	for k := range hashedRecordKeysV1 {
		keys[k] = true
	}
	for _, k := range []string{
		"amount_parse_status", "applied_rule_results", "primary_citation", "applied_primary_citation",
		"suggested_response", "engine_version", "policy_set_hash", "schema_version",
	} {
		keys[k] = true
	}
	return keys
}()

// recordFields is what the verifier learned about one record's keys.
type recordFields struct {
	// present lists the top-level keys whose value is not null.
	present []string
}

// decodeTraceRecord decodes one JSONL record after rejecting duplicate keys.
func decodeTraceRecord(raw []byte) (domain.DecisionTrace, recordFields, error) {
	var t domain.DecisionTrace
	var fields recordFields
	if err := checkDuplicateKeys(raw); err != nil {
		return t, fields, err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return t, fields, fmt.Errorf("parse JSON: %w", err)
	}
	if err := json.Unmarshal(raw, &t); err != nil {
		return t, fields, fmt.Errorf("parse JSON: %w", err)
	}
	for k, v := range top {
		if string(bytes.TrimSpace(v)) == "null" {
			continue
		}
		fields.present = append(fields.present, k)
	}
	sort.Strings(fields.present)
	return t, fields, nil
}

// checkRecordFields applies the per-version key rules. For v3 it returns an
// error when the record is not exactly what a v3 writer emits. For v1 and v2
// it returns the present keys that are unknown and the present known keys the
// version's hash does not cover.
func checkRecordFields(raw []byte, t *domain.DecisionTrace, fields recordFields, version string) (unknown, unhashed []string, err error) {
	for _, k := range fields.present {
		if !traceRecordKeys[k] {
			// encoding/json reads a key in another case as the field itself,
			// so the hash covers a value that case-sensitive readers do not
			// see under the field's name. No writer emits such a key.
			if known, ok := foldedTraceRecordKeys[foldJSONKey(k)]; ok {
				return nil, nil, fmt.Errorf("field name %q is %q in another case", k, known)
			}
			unknown = append(unknown, k)
			continue
		}
		switch version {
		case canonicalTraceVersionV1:
			if !hashedRecordKeysV1[k] {
				unhashed = append(unhashed, k)
			}
		case canonicalTraceVersionV2:
			if !hashedRecordKeysV2[k] {
				unhashed = append(unhashed, k)
			}
		}
	}
	if version != canonicalTraceVersionV3 {
		return unknown, unhashed, nil
	}
	if len(unknown) > 0 {
		return nil, nil, fmt.Errorf("v3 record has field %q that a v3 record does not define", unknown[0])
	}
	// The line must be exactly what a v3 writer emits for the decoded record.
	// The hash covers decoded values, and some line edits keep them: a key
	// the schema does not define at any depth (also with a null or empty
	// value), an explicit empty value the writer omits, a timestamp in
	// another offset, a rounded float stored with other digits, another key
	// order, number spelling, string escape or whitespace. Different JSON
	// readers can read such a line differently, so none is accepted.
	// Whitespace around the JSON object is line framing, not record content:
	// the reader has always accepted it (and CRLF), so it is not compared.
	again, err := MarshalTraceRecord(t)
	if err != nil {
		return nil, nil, fmt.Errorf("re-encode record: %w", err)
	}
	body := bytes.TrimSpace(raw)
	if !bytes.Equal(body, again) {
		return nil, nil, fmt.Errorf("v3 record does not match its v3 encoding byte for byte at offset %d (an unknown or explicitly empty field, a field name in another case, a timestamp not in UTC, a rounded number stored with other digits, or other key order, number spelling, escapes or whitespace)", firstDifference(body, again))
	}
	return nil, nil, nil
}

func firstDifference(a, b []byte) int {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return n
}

// checkDuplicateKeys rejects a JSON value in which one object has two keys
// that are equal, or equal when compared case-insensitively (encoding/json
// maps both to the same struct field). Inside context_snapshot, which is
// free-form JSON decoded into maps, only exact duplicates are rejected.
func checkDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := walkJSONValue(dec, 0, true); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("parse JSON: trailing data after record")
		}
		return fmt.Errorf("parse JSON: %w", err)
	}
	return nil
}

const maxRecordJSONDepth = 10000

func walkJSONValue(dec *json.Decoder, depth int, foldCase bool) error {
	if depth > maxRecordJSONDepth {
		return fmt.Errorf("parse JSON: nesting deeper than %d", maxRecordJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("parse JSON: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '[':
		for dec.More() {
			if err := walkJSONValue(dec, depth+1, foldCase); err != nil {
				return err
			}
		}
	case '{':
		seen := make(map[string]bool)
		seenFolded := make(map[string]string)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("parse JSON: %w", err)
			}
			key, _ := keyTok.(string)
			if seen[key] {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = true
			if foldCase {
				folded := foldJSONKey(key)
				if other, dup := seenFolded[folded]; dup {
					return fmt.Errorf("duplicate JSON key %q (encoding/json reads it as the same field as %q)", key, other)
				}
				seenFolded[folded] = key
			}
			childFold := foldCase && !(depth == 0 && key == "context_snapshot")
			if err := walkJSONValue(dec, depth+1, childFold); err != nil {
				return err
			}
		}
	}
	// Consume the closing delimiter.
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("parse JSON: %w", err)
	}
	return nil
}

// foldJSONKey folds a key the way encoding/json matches object keys to
// struct fields: ASCII letters by case, other runes to the smallest rune of
// their Unicode simple-fold orbit (so "ſ" matches "s" and "K" matches "k").
func foldJSONKey(key string) string {
	var b strings.Builder
	for _, r := range key {
		if r < utf8.RuneSelf {
			if 'a' <= r && r <= 'z' {
				r -= 'a' - 'A'
			}
			b.WriteRune(r)
			continue
		}
		for {
			r2 := unicode.SimpleFold(r)
			if r2 <= r {
				r = r2
				break
			}
			r = r2
		}
		b.WriteRune(r)
	}
	return b.String()
}

// foldedTraceRecordKeys maps the folded form of every DecisionTrace key to
// the key itself.
var foldedTraceRecordKeys = func() map[string]string {
	out := make(map[string]string, len(traceRecordKeys))
	for k := range traceRecordKeys {
		out[foldJSONKey(k)] = k
	}
	return out
}()
