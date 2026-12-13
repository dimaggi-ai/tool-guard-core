package audit

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// fieldsChain writes a valid chain of n records of one canonical version.
// fill sets extra fields on every record before it is hashed.
func fieldsChain(t testing.TB, version string, n int, fill func(*domain.DecisionTrace)) [][]byte {
	t.Helper()
	base := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	prev := ""
	lines := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		tr := domain.DecisionTrace{
			TraceID: "rec-" + string(rune('a'+i)), EnvelopeID: "env-" + string(rune('a'+i)),
			SessionID: "s", ToolName: "Bash", ToolGroup: "shell",
			Timestamp: base.Add(time.Duration(i) * time.Second),
			Decision:  domain.DecisionDenied, ActionTaken: domain.ActionDenied,
			DecisionReason: "denied by rule", Mode: domain.PolicyModeEnforcement,
			RulesEvaluated: 1, RulesTriggered: 1, PoliciesMatched: 1,
			RuleResults: []domain.RuleResult{{
				RuleID: "r1", RuleName: "rule one", PolicyID: "p1", PolicyVersion: 1,
				Matched: true, Effect: domain.EffectDeny, Severity: "high",
			}},
			EvaluationDurationMs: 0.00001,
			PreviousTraceHash:    prev,
			CanonicalVersion:     version,
			SchemaVersion:        version,
		}
		if version != "" {
			tr.EngineVersion = "v0.9.0-test"
			tr.PolicySetHash = "sha256:" + strings.Repeat("a", 64)
		}
		if fill != nil {
			fill(&tr)
		}
		h, err := ComputeCanonicalTraceHash(&tr)
		if err != nil {
			t.Fatal(err)
		}
		tr.TraceHash = h
		line, err := MarshalTraceRecord(&tr)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
		prev = h
	}
	return lines
}

func setAllFormerlyUnhashed(tr *domain.DecisionTrace) {
	id := "esc-1"
	at := time.Date(2026, 12, 8, 10, 0, 1, 0, time.UTC)
	tr.ParametersRedacted = []byte(`{"command":"echo 1"}`)
	tr.ContextSnapshot = json.RawMessage(`{"customer_tier":"basic","cumulative_amount":10}`)
	tr.EscalationID = &id
	tr.EscalatedAt = &at
	tr.ResolvedAt = &at
	tr.Resolution = "denied"
	tr.AgentTokensIn = 100
	tr.AgentTokensOut = 20
	tr.AgentLLMCostUSD = 0.0125
}

func editRecord(t *testing.T, line []byte, edit func(map[string]any)) []byte {
	t.Helper()
	var rec map[string]any
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&rec); err != nil {
		t.Fatal(err)
	}
	edit(rec)
	out, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestCanonicalV3HashesEveryTraceField changes each top-level field of a v3
// trace in turn and requires the hash to change (or the trace to be
// rejected). The table must name every DecisionTrace JSON key, so a field
// added to DecisionTrace later fails this test until v3 or a new version
// covers it.
func TestCanonicalV3HashesEveryTraceField(t *testing.T) {
	newTrace := func() *domain.DecisionTrace {
		lines := fieldsChain(t, canonicalTraceVersionV3, 1, setAllFormerlyUnhashed)
		var tr domain.DecisionTrace
		if err := json.Unmarshal(lines[0], &tr); err != nil {
			t.Fatal(err)
		}
		return &tr
	}
	other := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	otherID := "esc-2"
	edits := map[string]func(*domain.DecisionTrace){
		"trace_id":                 func(tr *domain.DecisionTrace) { tr.TraceID = "x" },
		"timestamp":                func(tr *domain.DecisionTrace) { tr.Timestamp = other },
		"org_id":                   func(tr *domain.DecisionTrace) { tr.OrgID = "x" },
		"envelope_id":              func(tr *domain.DecisionTrace) { tr.EnvelopeID = "x" },
		"agent_id":                 func(tr *domain.DecisionTrace) { tr.AgentID = "x" },
		"agent_version":            func(tr *domain.DecisionTrace) { tr.AgentVersion = "x" },
		"session_id":               func(tr *domain.DecisionTrace) { tr.SessionID = "x" },
		"turn_number":              func(tr *domain.DecisionTrace) { tr.TurnNumber = 9 },
		"tool_name":                func(tr *domain.DecisionTrace) { tr.ToolName = "x" },
		"tool_group":               func(tr *domain.DecisionTrace) { tr.ToolGroup = "x" },
		"amount":                   func(tr *domain.DecisionTrace) { tr.Amount = 1 },
		"amount_parse_status":      func(tr *domain.DecisionTrace) { tr.AmountParseStatus = "invalid" },
		"decision":                 func(tr *domain.DecisionTrace) { tr.Decision = domain.DecisionAllowed },
		"action_taken":             func(tr *domain.DecisionTrace) { tr.ActionTaken = domain.ActionAllowed },
		"decision_reason":          func(tr *domain.DecisionTrace) { tr.DecisionReason = "x" },
		"mode":                     func(tr *domain.DecisionTrace) { tr.Mode = domain.PolicyModeShadow },
		"policies_matched":         func(tr *domain.DecisionTrace) { tr.PoliciesMatched = 9 },
		"rules_evaluated":          func(tr *domain.DecisionTrace) { tr.RulesEvaluated = 9 },
		"rules_triggered":          func(tr *domain.DecisionTrace) { tr.RulesTriggered = 9 },
		"rule_results":             func(tr *domain.DecisionTrace) { tr.RuleResults[0].Effect = domain.EffectAllow },
		"applied_rule_results":     func(tr *domain.DecisionTrace) { tr.AppliedRuleResults = tr.RuleResults },
		"primary_citation":         func(tr *domain.DecisionTrace) { tr.PrimaryCitation = &domain.Citation{Section: "1"} },
		"applied_primary_citation": func(tr *domain.DecisionTrace) { tr.AppliedPrimaryCitation = &domain.Citation{Section: "1"} },
		"suggested_response":       func(tr *domain.DecisionTrace) { tr.SuggestedResponse = "x" },
		"is_near_miss":             func(tr *domain.DecisionTrace) { tr.IsNearMiss = true },
		"escalation_id":            func(tr *domain.DecisionTrace) { tr.EscalationID = &otherID },
		"escalated_to":             func(tr *domain.DecisionTrace) { tr.EscalatedTo = "x" },
		"escalated_at":             func(tr *domain.DecisionTrace) { tr.EscalatedAt = &other },
		"resolved_at":              func(tr *domain.DecisionTrace) { tr.ResolvedAt = &other },
		"resolution":               func(tr *domain.DecisionTrace) { tr.Resolution = "approved" },
		"_canonical_v":             func(tr *domain.DecisionTrace) { tr.CanonicalVersion = canonicalTraceVersionV2 },
		"previous_trace_hash":      func(tr *domain.DecisionTrace) { tr.PreviousTraceHash = "sha256:x" },
		"signed_by":                func(tr *domain.DecisionTrace) { tr.SignedBy = "x" },
		"engine_version":           func(tr *domain.DecisionTrace) { tr.EngineVersion = "v9" },
		"policy_set_hash":          func(tr *domain.DecisionTrace) { tr.PolicySetHash = "sha256:" + strings.Repeat("b", 64) },
		"schema_version":           func(tr *domain.DecisionTrace) { tr.SchemaVersion = canonicalTraceVersionV2 },
		"parameters_redacted":      func(tr *domain.DecisionTrace) { tr.ParametersRedacted = []byte(`{"command":"echo 2"}`) },
		"context_snapshot":         func(tr *domain.DecisionTrace) { tr.ContextSnapshot = json.RawMessage(`{"customer_tier":"gold"}`) },
		"evaluation_duration_ms":   func(tr *domain.DecisionTrace) { tr.EvaluationDurationMs = 5 },
		"agent_tokens_in":          func(tr *domain.DecisionTrace) { tr.AgentTokensIn = 999999 },
		"agent_tokens_out":         func(tr *domain.DecisionTrace) { tr.AgentTokensOut = 999999 },
		"agent_llm_cost_usd":       func(tr *domain.DecisionTrace) { tr.AgentLLMCostUSD = 12345.67 },
		"deep_eval_result":         func(tr *domain.DecisionTrace) { tr.DeepEvalResult = &domain.DeepEvalRecord{Status: "ok"} },
		"judge_evaluations":        func(tr *domain.DecisionTrace) { tr.JudgeEvaluations = goldenJudgeRecords() },
	}
	for key := range traceRecordKeys {
		if key == "trace_hash" {
			continue // the hash itself; the encoder blanks it
		}
		if _, ok := edits[key]; !ok {
			t.Errorf("DecisionTrace field %q has no edit row: add one, and make sure canonical v3 hashes it", key)
		}
	}
	for key, edit := range edits {
		t.Run(key, func(t *testing.T) {
			tr := newTrace()
			before, err := ComputeCanonicalTraceHash(tr)
			if err != nil {
				t.Fatal(err)
			}
			edit(tr)
			after, err := ComputeCanonicalTraceHash(tr)
			if err == nil && after == before {
				t.Fatalf("changing %s does not change the v3 hash", key)
			}
		})
	}
}

// TestVerifyV3DetectsEditOfFormerlyUnhashedFields is the D-1 reproduction:
// record 2 of a 3-record log is edited in a field that v1/v2 leave outside
// the hash. A v3 log must fail at line 2.
func TestVerifyV3DetectsEditOfFormerlyUnhashedFields(t *testing.T) {
	edits := map[string]func(map[string]any){
		"resolution added":       func(r map[string]any) { delete(r, "resolution"); r["resolution"] = "approved" },
		"resolution changed":     func(r map[string]any) { r["resolution"] = "approved" },
		"escalation id changed":  func(r map[string]any) { r["escalation_id"] = "esc-forged-123" },
		"escalated_at changed":   func(r map[string]any) { r["escalated_at"] = "2027-01-01T00:00:00Z" },
		"resolved_at removed":    func(r map[string]any) { delete(r, "resolved_at") },
		"tokens in changed":      func(r map[string]any) { r["agent_tokens_in"] = 999999 },
		"tokens out changed":     func(r map[string]any) { r["agent_tokens_out"] = 999999 },
		"cost changed":           func(r map[string]any) { r["agent_llm_cost_usd"] = 12345.67 },
		"parameters changed":     func(r map[string]any) { r["parameters_redacted"] = "Zm9yZ2Vk" },
		"context changed":        func(r map[string]any) { r["context_snapshot"] = map[string]any{"customer_tier": "forged_admin"} },
		"context removed":        func(r map[string]any) { delete(r, "context_snapshot") },
		"context member renamed": func(r map[string]any) { r["context_snapshot"] = map[string]any{"customer_tierX": "basic"} },
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			lines := fieldsChain(t, canonicalTraceVersionV3, 3, setAllFormerlyUnhashed)
			if rep := verifyLines(t, lines); !rep.Intact {
				t.Fatalf("unedited chain rejected: %+v", rep)
			}
			lines[1] = editRecord(t, lines[1], edit)
			rep := verifyLines(t, lines)
			if rep.Intact || rep.FirstFailureAt != 2 {
				t.Fatalf("edit not detected at line 2: %+v", rep)
			}
		})
	}
	// The same edits, on records that never had the fields: adding them must
	// also break the hash.
	lines := fieldsChain(t, canonicalTraceVersionV3, 3, nil)
	lines[1] = editRecord(t, lines[1], func(r map[string]any) {
		r["resolution"] = "approved"
		r["escalation_id"] = "esc-forged-123"
		r["agent_tokens_in"] = 999999
	})
	if rep := verifyLines(t, lines); rep.Intact || rep.FirstFailureAt != 2 {
		t.Fatalf("added fields not detected at line 2: %+v", rep)
	}
}

// TestV3RecordRoundTripsThroughWriterAndVerifier covers values whose JSONL
// spelling differs from the value the writer hashed.
func TestV3RecordRoundTripsThroughWriterAndVerifier(t *testing.T) {
	cases := map[string]func(*domain.DecisionTrace){
		"snapshot with spaces, key order and HTML characters": func(tr *domain.DecisionTrace) {
			tr.ContextSnapshot = json.RawMessage("{ \"b\" : 1.50,\n \"a\": \"<x & y>\", \"c\": [1, {\"z\": null}] }")
		},
		"snapshot is JSON null": func(tr *domain.DecisionTrace) { tr.ContextSnapshot = json.RawMessage("null") },
		"snapshot keys equal except case": func(tr *domain.DecisionTrace) {
			tr.ContextSnapshot = json.RawMessage(`{"a":1,"A":2}`)
		},
		"negative zero cost": func(tr *domain.DecisionTrace) { tr.AgentLLMCostUSD = math.Copysign(0, -1) },
		"escalated_at not in UTC": func(tr *domain.DecisionTrace) {
			at := time.Date(2026, 1, 2, 3, 4, 5, 6, time.FixedZone("x", 7200))
			tr.EscalatedAt = &at
		},
		"empty escalation id":      func(tr *domain.DecisionTrace) { id := ""; tr.EscalationID = &id },
		"parameters with any byte": func(tr *domain.DecisionTrace) { tr.ParametersRedacted = []byte{0, 0xff, '<'} },
		"all fields set":           setAllFormerlyUnhashed,
	}
	for name, fill := range cases {
		t.Run(name, func(t *testing.T) {
			lines := fieldsChain(t, canonicalTraceVersionV3, 2, fill)
			if rep := verifyLines(t, lines); !rep.Intact || strings.Contains(rep.Note, "outside the trace hash") {
				t.Fatalf("writer output rejected: %+v\n%s", rep, lines[0])
			}
		})
	}
}

// TestVerifyRejectsDuplicateKeys: encoding/json keeps the last of two equal
// keys and matches keys case-insensitively, so a record with both could show
// one decision to a first-wins or case-sensitive reader and another to the
// verifier. Every canonical version rejects them.
func TestVerifyRejectsDuplicateKeys(t *testing.T) {
	prefix := func(p string) func([]byte) []byte {
		return func(line []byte) []byte { return append([]byte("{"+p+","), line[1:]...) }
	}
	edits := map[string]func([]byte) []byte{
		"same key first":    prefix(`"decision":"allowed","action_taken":"allowed"`),
		"same key last":     func(line []byte) []byte { return append(line[:len(line)-1], []byte(`,"decision":"allowed"}`)...) },
		"key in upper case": prefix(`"DECISION":"allowed"`),
		"key with long s":   prefix(`"deciſion":"allowed"`),
		"key with kelvin":   prefix(`"agent_to` + "K" + `ens_in":5`),
		"nested key twice": func(line []byte) []byte {
			return bytes.Replace(line, []byte(`"effect":"deny"`), []byte(`"effect":"allow","effect":"deny"`), 1)
		},
		"nested key in other case": func(line []byte) []byte {
			return bytes.Replace(line, []byte(`"effect":"deny"`), []byte(`"Effect":"allow","effect":"deny"`), 1)
		},
		"snapshot key twice": func(line []byte) []byte {
			return bytes.Replace(line, []byte(`"customer_tier":"basic"`), []byte(`"customer_tier":"gold","customer_tier":"basic"`), 1)
		},
	}
	for _, version := range []string{canonicalTraceVersionV2, canonicalTraceVersionV3} {
		for name, edit := range edits {
			t.Run(version+"/"+name, func(t *testing.T) {
				fill := setAllFormerlyUnhashed
				lines := fieldsChain(t, version, 3, fill)
				edited := edit(append([]byte(nil), lines[1]...))
				if bytes.Equal(edited, lines[1]) {
					t.Fatal("edit did not apply")
				}
				lines[1] = edited
				rep := verifyLines(t, lines)
				if rep.Intact || rep.FirstFailureAt != 2 {
					t.Fatalf("duplicate key accepted: %+v\n%s", rep, edited)
				}
			})
		}
	}
}

// TestVerifyUnknownFieldsByVersion: a v3 record must hold only fields a v3
// writer emits. v1 and v2 records written by released versions keep
// verifying, and the report names the fields their hash does not cover.
func TestVerifyUnknownFieldsByVersion(t *testing.T) {
	t.Run("v3 unknown top-level field", func(t *testing.T) {
		lines := fieldsChain(t, canonicalTraceVersionV3, 2, nil)
		lines[1] = editRecord(t, lines[1], func(r map[string]any) { r["approved_by"] = "admin" })
		if rep := verifyLines(t, lines); rep.Intact || !strings.Contains(rep.FailureReason, `"approved_by"`) {
			t.Fatalf("unknown v3 field accepted: %+v", rep)
		}
	})
	t.Run("v3 unknown nested field", func(t *testing.T) {
		lines := fieldsChain(t, canonicalTraceVersionV3, 2, nil)
		lines[1] = editRecord(t, lines[1], func(r map[string]any) {
			r["rule_results"].([]any)[0].(map[string]any)["override"] = "allow"
		})
		if rep := verifyLines(t, lines); rep.Intact {
			t.Fatalf("unknown nested v3 field accepted: %+v", rep)
		}
	})
	t.Run("v3 field name in other case only", func(t *testing.T) {
		lines := fieldsChain(t, canonicalTraceVersionV3, 2, nil)
		lines[1] = editRecord(t, lines[1], func(r map[string]any) { r["Decision_Reason"] = r["decision_reason"]; delete(r, "decision_reason") })
		if rep := verifyLines(t, lines); rep.Intact || !strings.Contains(rep.FailureReason, "in another case") {
			t.Fatalf("case-variant v3 field accepted: %+v", rep)
		}
	})
	// A v3 line must be exactly what the writer emits (AU-03, general item):
	// an explicit empty value or a respelled number is an edit and fails.
	for name, edit := range map[string]func(map[string]any){
		"explicit empty string": func(r map[string]any) { r["agent_version"] = "" },
		"explicit null":         func(r map[string]any) { r["escalation_id"] = nil },
		"respelled number":      func(r map[string]any) { r["evaluation_duration_ms"] = json.Number("1e-05") },
		"nested explicit empty": func(r map[string]any) { r["rule_results"].([]any)[0].(map[string]any)["details"] = "" },
	} {
		t.Run("v3 "+name+" is rejected", func(t *testing.T) {
			lines := fieldsChain(t, canonicalTraceVersionV3, 2, nil)
			lines[1] = editRecord(t, lines[1], edit)
			if rep := verifyLines(t, lines); rep.Intact {
				t.Fatalf("edited v3 record verified: %+v", rep)
			}
		})
	}
	t.Run("v2 unknown and unhashed fields are reported", func(t *testing.T) {
		lines := fieldsChain(t, canonicalTraceVersionV2, 3, nil)
		lines[1] = editRecord(t, lines[1], func(r map[string]any) {
			r["resolution"] = "approved"
			r["escalation_id"] = "esc-forged-123"
			r["agent_tokens_in"] = 999999
			r["approved_by"] = "admin"
		})
		rep := verifyLines(t, lines)
		if !rep.Intact {
			t.Fatalf("v2 record with unhashed fields must still verify: %+v", rep)
		}
		want := noteUnhashedFields + "agent_tokens_in (1 record), escalation_id (1 record), resolution (1 record). " +
			noteUnknownFields + "approved_by (1 record)."
		if rep.Note != want {
			t.Errorf("note = %q\nwant  %q", rep.Note, want)
		}
	})
	t.Run("v1 suggested_response is reported as unhashed", func(t *testing.T) {
		lines := fieldsChain(t, "", 2, func(tr *domain.DecisionTrace) {
			tr.SchemaVersion = ""
			tr.SuggestedResponse = "ask a human"
		})
		rep, err := VerifyChainFromReader(bytes.NewReader(bytes.Join(lines, []byte("\n"))))
		if err != nil {
			t.Fatal(err)
		}
		if !rep.Intact || !strings.Contains(rep.Note, "suggested_response (2 records)") {
			t.Fatalf("v1 unhashed field not reported: %+v", rep)
		}
	})
	t.Run("v2 field name in other case fails", func(t *testing.T) {
		lines := fieldsChain(t, canonicalTraceVersionV2, 2, nil)
		lines[1] = editRecord(t, lines[1], func(r map[string]any) { r["DECISION_REASON"] = r["decision_reason"]; delete(r, "decision_reason") })
		if rep := verifyLines(t, lines); rep.Intact {
			t.Fatalf("case-variant v2 field accepted: %+v", rep)
		}
	})
}

func TestVerifyEmptyLogNotesNoRecords(t *testing.T) {
	rep, err := VerifyChainFromReader(bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Intact || rep.Records != 0 || !strings.Contains(rep.Note, "No records") {
		t.Fatalf("empty log report: %+v", rep)
	}
}
