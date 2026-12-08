package domain

import (
	"encoding/json"
	"testing"
)

// The public policy loader rejects deep_evaluation in a policy file, and Core
// never evaluates it. It stays in the Go model because the DIMAGGI product reads
// this shape out of its own policy store. These tests pin the decoding contract
// that compatibility rests on: the context alias, context_file precedence, and
// that the field survives a Policy decode.

func TestDeepEvalConfigAliasContextFile(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantFile  string
		wantModel string
	}{
		{
			name:      "context_file is the JSON name",
			input:     `{"model":"gemma4:e4b","context_file":"doc.pdf"}`,
			wantFile:  "doc.pdf",
			wantModel: "gemma4:e4b",
		},
		{
			name:      "context is the alias the enterprise loader produces",
			input:     `{"model":"gemma4:e4b","context":"doc.pdf"}`,
			wantFile:  "doc.pdf",
			wantModel: "gemma4:e4b",
		},
		{
			name:     "context_file wins when both are present",
			input:    `{"context_file":"primary.pdf","context":"backup.pdf"}`,
			wantFile: "primary.pdf",
		},
		{
			name:     "neither leaves it empty",
			input:    `{"model":"x"}`,
			wantFile: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var cfg DeepEvalConfig
			if err := json.Unmarshal([]byte(tc.input), &cfg); err != nil {
				t.Fatalf("unmarshal DeepEvalConfig: %v", err)
			}
			if cfg.ContextFile != tc.wantFile {
				t.Fatalf("ContextFile = %q, want %q", cfg.ContextFile, tc.wantFile)
			}
			if tc.wantModel != "" && cfg.Model != tc.wantModel {
				t.Fatalf("Model = %q, want %q", cfg.Model, tc.wantModel)
			}
		})
	}
}

// A bad deep_evaluation body is still an error: the alias decode must not turn a
// malformed shape into a silently empty config.
func TestDeepEvalConfigRejectsWrongTypes(t *testing.T) {
	for _, input := range []string{
		`{"model":42}`,
		`{"confidence_threshold":"high"}`,
		`{"context":{}}`,
	} {
		var cfg DeepEvalConfig
		if err := json.Unmarshal([]byte(input), &cfg); err == nil {
			t.Errorf("unmarshal %s: want an error, got %+v", input, cfg)
		}
	}
}

func TestPolicyKeepsDeepEvaluationOnDecode(t *testing.T) {
	input := `{
		"policy_id":"test-policy",
		"deep_evaluation":{"model":"gemma4:e4b","context":"clinical-guidance"}
	}`

	var p Policy
	if err := json.Unmarshal([]byte(input), &p); err != nil {
		t.Fatalf("unmarshal Policy: %v", err)
	}
	if p.DeepEvaluation == nil {
		t.Fatal("DeepEvaluation is nil after decode")
	}
	if p.DeepEvaluation.ContextFile != "clinical-guidance" {
		t.Fatalf("ContextFile = %q, want clinical-guidance", p.DeepEvaluation.ContextFile)
	}

	// Absent stays absent, so a Core policy that never mentions it does not
	// gain an empty block on the wire.
	var q Policy
	if err := json.Unmarshal([]byte(`{"policy_id":"p"}`), &q); err != nil {
		t.Fatalf("unmarshal Policy: %v", err)
	}
	if q.DeepEvaluation != nil {
		t.Fatalf("DeepEvaluation = %+v, want nil", q.DeepEvaluation)
	}
}
