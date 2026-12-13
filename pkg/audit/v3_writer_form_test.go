package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// replaceOnce replaces the first old in line with new and fails the test when
// line does not contain old. The rest of the line keeps its exact bytes, so a
// failure can only come from the edit itself.
func replaceOnce(t *testing.T, line []byte, old, new string) []byte {
	t.Helper()
	if !bytes.Contains(line, []byte(old)) {
		t.Fatalf("line does not contain %q: %s", old, line)
	}
	return bytes.Replace(line, []byte(old), []byte(new), 1)
}

// JSON escapes for 'd' and 'a', and a sum computed at run time so it keeps
// its float error (0.1 + 0.2 as constants folds to exactly 0.3).
const (
	unicodeEscapeD = "\\u0064"
	unicodeEscapeA = "\\u0061"
)

var sumWithFloatError = func() float64 { a, b := 0.1, 0.2; return a + b }()

// verifySecondRecordEdit edits record 2 of a 3-record chain and verifies it.
func verifySecondRecordEdit(t *testing.T, lines [][]byte, edit func([]byte) []byte) *StreamReport {
	t.Helper()
	edited := append([][]byte(nil), lines...)
	edited[1] = edit(append([]byte(nil), lines[1]...))
	return verifyLines(t, edited)
}

// writerFormFill sets every field whose v3 hash rounds or normalizes the
// stored value, at the values a writer stores (already rounded).
func writerFormFill(tr *domain.DecisionTrace) {
	setAllFormerlyUnhashed(tr)
	tr.EvaluationDurationMs = 1.234
	tr.PrimaryCitation = &domain.Citation{DocumentID: "doc-1", Section: "s1"}
	tr.DeepEvalResult = &domain.DeepEvalRecord{
		Status: "ok", Model: "m", ConfidenceThreshold: 0.7, ReportedConfidence: 0.85,
		Temperature: 0.2, ElapsedMs: 12,
	}
	tr.JudgeEvaluations = []domain.JudgeRecord{{
		RuleID: "r1", PolicyID: "p1", PolicyVersion: 1, Backend: "hook",
		Status: domain.JudgeStatusOK, Verdict: domain.JudgeVerdictForbidden,
		Category: "exfil", Confidence: 0.9, Model: "m", LatencyMs: 3, Fired: true,
	}}
}

// TestVerifyV3RejectsUnknownKeysAtAnyDepth is AU-03: a key canonical v3 does
// not define, at any depth and with any value, including null and the empty
// values a writer omits, fails verification. So does an explicit empty value
// for a field the writer omits when it is empty.
func TestVerifyV3RejectsUnknownKeysAtAnyDepth(t *testing.T) {
	lines := fieldsChain(t, canonicalTraceVersionV3, 3, writerFormFill)
	if r := verifyLines(t, lines); !r.Intact {
		t.Fatalf("unedited chain: %+v", r)
	}
	cases := map[string]func(*testing.T, []byte) []byte{
		"top-level null": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `{"trace_id"`, `{"forged_null_field":null,"trace_id"`)
		},
		"top-level false": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `{"trace_id"`, `{"forged":false,"trace_id"`)
		},
		"top-level empty object": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `{"trace_id"`, `{"forged":{},"trace_id"`)
		},
		"rule_results[0] empty values": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `"rule_id":"r1",`, `"rule_id":"r1","forged_empty_bool":false,"forged_empty_num":0,"forged_empty_str":"","forged_empty_arr":[],"forged_empty_obj":{},`)
		},
		"rule_results[0] null": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `"rule_id":"r1",`, `"rule_id":"r1","forged":null,`)
		},
		"citation zero number": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `"document_id":"doc-1"`, `"document_id":"doc-1","forged":0`)
		},
		"deep_eval_result empty string": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `"status":"ok","model":"m","prompt_template_version"`, `"status":"ok","forged":"","model":"m","prompt_template_version"`)
		},
		"judge_evaluations[0] empty array": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `"backend":"hook"`, `"backend":"hook","forged":[]`)
		},
		// Runs on a chain written without a cost; see the loop.
		"agent_llm_cost_usd -0 when omitted": nil,
		"explicit empty amount_parse_status": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `"amount":0,`, `"amount":0,"amount_parse_status":"",`)
		},
		"explicit null for an omitted pointer": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `"is_near_miss":false,`, `"is_near_miss":false,"applied_primary_citation":null,`)
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			// The cost case removes the stored cost, which the hash covers,
			// so it runs on a chain written without a cost.
			src := lines
			if strings.Contains(name, "-0") {
				src = fieldsChain(t, canonicalTraceVersionV3, 3, func(tr *domain.DecisionTrace) {
					writerFormFill(tr)
					tr.AgentLLMCostUSD = 0
				})
				edit = func(t *testing.T, l []byte) []byte {
					return replaceOnce(t, l, `"agent_tokens_out":20`, `"agent_tokens_out":20,"agent_llm_cost_usd":-0`)
				}
			}
			r := verifySecondRecordEdit(t, src, func(l []byte) []byte { return edit(t, l) })
			if r.Intact || r.FirstFailureAt != 2 {
				t.Fatalf("edited v3 record verified: %+v", r)
			}
		})
	}
}

// TestVerifyV3RejectsTimestampNotInWriterForm is AU-04: a v3 writer stores
// every timestamp in UTC with a Z suffix and no trailing zeros. The same
// instant in another form fails verification.
func TestVerifyV3RejectsTimestampNotInWriterForm(t *testing.T) {
	fill := func(tr *domain.DecisionTrace) {
		writerFormFill(tr)
		tr.Timestamp = tr.Timestamp.Add(129577258 * time.Nanosecond)
	}
	lines := fieldsChain(t, canonicalTraceVersionV3, 3, fill)
	if r := verifyLines(t, lines); !r.Intact {
		t.Fatalf("unedited chain: %+v", r)
	}
	cases := map[string][2]string{
		"+08:00 same instant":   {`"timestamp":"2026-12-08T10:00:01.129577258Z"`, `"timestamp":"2026-12-08T18:00:01.129577258+08:00"`},
		"+00:00":                {`"timestamp":"2026-12-08T10:00:01.129577258Z"`, `"timestamp":"2026-12-08T10:00:01.129577258+00:00"`},
		"-05:30 same instant":   {`"timestamp":"2026-12-08T10:00:01.129577258Z"`, `"timestamp":"2026-12-08T04:30:01.129577258-05:30"`},
		"trailing zero":         {`"timestamp":"2026-12-08T10:00:01.129577258Z"`, `"timestamp":"2026-12-08T10:00:01.1295772580Z"`},
		"escalated_at shifted":  {`"escalated_at":"2026-12-08T10:00:01Z"`, `"escalated_at":"2026-12-08T11:00:01+01:00"`},
		"resolved_at with zero": {`"resolved_at":"2026-12-08T10:00:01Z"`, `"resolved_at":"2026-12-08T10:00:01.000Z"`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := verifySecondRecordEdit(t, lines, func(l []byte) []byte { return replaceOnce(t, l, c[0], c[1]) })
			if r.Intact || r.FirstFailureAt != 2 {
				t.Fatalf("edited v3 timestamp verified: %+v", r)
			}
		})
	}

	// v1 and v2 records keep their rule: the hash covers the instant, and
	// writers before v3 did not promise UTC.
	for _, version := range []string{"", canonicalTraceVersionV2} {
		old := fieldsChain(t, version, 3, func(tr *domain.DecisionTrace) {
			tr.Timestamp = tr.Timestamp.In(time.FixedZone("", 8*3600))
		})
		if !bytes.Contains(old[1], []byte(`+08:00"`)) {
			t.Fatalf("fixture has no offset: %s", old[1])
		}
		if r := verifyLines(t, old); !r.Intact {
			t.Fatalf("version %q record with an offset no longer verifies: %+v", version, r)
		}
	}
}

// TestVerifyV3RejectsFloatInsideRoundingBucket is AU-05: canonical v3 hashes
// some floats after rounding. A stored value other than the rounded value
// (same hash) fails verification.
func TestVerifyV3RejectsFloatInsideRoundingBucket(t *testing.T) {
	lines := fieldsChain(t, canonicalTraceVersionV3, 3, writerFormFill)
	cases := map[string][2]string{
		"evaluation_duration_ms":             {`"evaluation_duration_ms":1.234`, `"evaluation_duration_ms":1.2343`},
		"evaluation_duration_ms below":       {`"evaluation_duration_ms":1.234`, `"evaluation_duration_ms":1.2336`},
		"deep_eval reported_confidence":      {`"reported_confidence":0.85`, `"reported_confidence":0.85004`},
		"deep_eval confidence_threshold":     {`"confidence_threshold":0.7`, `"confidence_threshold":0.70003`},
		"deep_eval temperature":              {`"temperature":0.2`, `"temperature":0.2000004`},
		"judge confidence":                   {`"confidence":0.9`, `"confidence":0.90004`},
		"evaluation_duration_ms 1.234 as e0": {`"evaluation_duration_ms":1.234`, `"evaluation_duration_ms":1.234e0`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := verifySecondRecordEdit(t, lines, func(l []byte) []byte { return replaceOnce(t, l, c[0], c[1]) })
			if r.Intact || r.FirstFailureAt != 2 {
				t.Fatalf("edited v3 float verified: %+v", r)
			}
		})
	}
}

// TestVerifyV3RejectsReencodedLine covers edits that keep every decoded value
// and so every hash input: key order, number spelling, string escapes and
// whitespace. A v3 line must be byte for byte what the writer emits.
func TestVerifyV3RejectsReencodedLine(t *testing.T) {
	lines := fieldsChain(t, canonicalTraceVersionV3, 3, writerFormFill)
	cases := map[string]func(*testing.T, []byte) []byte{
		"key order": func(t *testing.T, l []byte) []byte {
			l = replaceOnce(t, l, `"tool_name":"Bash","tool_group":"shell"`, `"tool_group":"shell","tool_name":"Bash"`)
			return l
		},
		"number 0 as 0.0": func(t *testing.T, l []byte) []byte { return replaceOnce(t, l, `"amount":0,`, `"amount":0.0,`) },
		"number 0 as 0e0": func(t *testing.T, l []byte) []byte { return replaceOnce(t, l, `"amount":0,`, `"amount":0e0,`) },
		"cost spelled with exponent": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `"agent_llm_cost_usd":0.0125`, `"agent_llm_cost_usd":1.25e-2`)
		},
		"unicode escape in string": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `"decision_reason":"denied by rule"`, `"decision_reason":"`+unicodeEscapeD+`enied by rule"`)
		},
		"snapshot unicode escape": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `"customer_tier":"basic"`, `"customer_tier":"b`+unicodeEscapeA+`sic"`)
		},
		"snapshot whitespace": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `{"cumulative_amount":10,`, `{"cumulative_amount": 10, `)
		},
		"escaped slash": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `"decision_reason":"denied by rule"`, `"decision_reason":"denied by rule\/"`)
		},
		"space after colon": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `"decision":"denied"`, `"decision": "denied"`)
		},
		"whitespace inside an object": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `,"decision":"denied"`, `, "decision":"denied"`)
		},
		"snapshot key order": func(t *testing.T, l []byte) []byte {
			return replaceOnce(t, l, `{"cumulative_amount":10,"customer_tier":"basic"}`, `{"customer_tier":"basic","cumulative_amount":10}`)
		},
		"base64 with newline escape": func(t *testing.T, l []byte) []byte {
			var rec struct {
				P string `json:"parameters_redacted"`
			}
			if err := json.Unmarshal(l, &rec); err != nil {
				t.Fatal(err)
			}
			return replaceOnce(t, l, rec.P, rec.P[:4]+`\n`+rec.P[4:])
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			r := verifySecondRecordEdit(t, lines, func(l []byte) []byte { return edit(t, l) })
			if r.Intact || r.FirstFailureAt != 2 {
				t.Fatalf("re-encoded v3 record verified: %+v", r)
			}
		})
	}
}

// TestMarshalTraceRecordStoresV3WriterForm pins the writer side of AU-04 and
// AU-05: MarshalTraceRecord stores a v3 trace with UTC timestamps and the
// rounded floats the hash commits, the hash does not change, and the record
// verifies. Values a writer computes with float error (a sum of durations)
// or reads with more digits (a reviewer score) are the inputs.
func TestMarshalTraceRecordStoresV3WriterForm(t *testing.T) {
	zone := time.FixedZone("", 8*3600)
	at := time.Date(2026, 12, 8, 18, 0, 0, 120000000, zone)
	lines := fieldsChain(t, canonicalTraceVersionV3, 2, func(tr *domain.DecisionTrace) {
		writerFormFill(tr)
		tr.Timestamp = tr.Timestamp.In(zone)
		tr.EscalatedAt = &at
		tr.EvaluationDurationMs = sumWithFloatError // 0.30000000000000004
		tr.DeepEvalResult.ReportedConfidence = 0.123456
		tr.DeepEvalResult.ConfidenceThreshold = 0.70001
		tr.DeepEvalResult.Temperature = 0.70000001
		tr.JudgeEvaluations[0].Confidence = 0.87345
	})
	for _, want := range []string{
		`"timestamp":"2026-12-08T10:00:01Z"`, `"escalated_at":"2026-12-08T10:00:00.12Z"`,
		`"evaluation_duration_ms":0.3,`, `"reported_confidence":0.1235,`, `"confidence_threshold":0.7,`,
		`"temperature":0.7}`, `"confidence":0.8735,`,
	} {
		if !bytes.Contains(lines[1], []byte(want)) {
			t.Errorf("record lacks %s: %s", want, lines[1])
		}
	}
	if r := verifyLines(t, lines); !r.Intact {
		t.Fatalf("writer-form chain does not verify: %+v", r)
	}

	// The stored form hashes the same as the trace the writer hashed.
	tr := &domain.DecisionTrace{
		TraceID: "x", Timestamp: at, Decision: domain.DecisionAllowed, ActionTaken: domain.ActionAllowed,
		EvaluationDurationMs: sumWithFloatError, CanonicalVersion: canonicalTraceVersionV3, SchemaVersion: canonicalTraceVersionV3,
		EngineVersion: "v", PolicySetHash: "sha256:" + strings.Repeat("b", 64),
		DeepEvalResult: &domain.DeepEvalRecord{ReportedConfidence: 0.123456, Temperature: -0.0000027},
	}
	before, err := ComputeCanonicalTraceHash(tr)
	if err != nil {
		t.Fatal(err)
	}
	stored := v3WriterForm(tr)
	after, err := ComputeCanonicalTraceHash(stored)
	if err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatalf("writer form changed the hash: %s != %s", before, after)
	}
	if tr.EvaluationDurationMs != sumWithFloatError || !tr.Timestamp.Equal(at) || tr.Timestamp.Location() != zone {
		t.Fatal("v3WriterForm changed its input")
	}

	// v2 records are stored as before.
	v2 := fieldsChain(t, canonicalTraceVersionV2, 1, func(tr *domain.DecisionTrace) { tr.EvaluationDurationMs = sumWithFloatError })
	if !bytes.Contains(v2[0], []byte(`"evaluation_duration_ms":0.30000000000000004`)) {
		t.Fatalf("v2 record changed: %s", v2[0])
	}
}
