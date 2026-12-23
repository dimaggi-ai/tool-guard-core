package jsoncheck

import (
	"strings"
	"testing"
)

func TestValidateDepth(t *testing.T) {
	if err := ValidateDepth([]byte(`{"a":{"b":{"c":1}}}`), 3); err != nil {
		t.Fatalf("depth 3 with cap 3 failed: %v", err)
	}
	if err := ValidateDepth([]byte(`{"a":{"b":{"c":1}}}`), 2); err == nil {
		t.Fatal("depth 3 with cap 2 succeeded, want error")
	}
	if err := ValidateDepth([]byte(`[[[1]]]`), 2); err == nil {
		t.Fatal("array depth 3 with cap 2 succeeded, want error")
	}
	// Syntax errors stop gracefully without panicking.
	if err := ValidateDepth([]byte(`{"a":`), 32); err != nil {
		t.Fatalf("truncated JSON within cap returned depth error: %v", err)
	}
}

func TestCheckDuplicateKeys_ExactAndNested(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{"top-level duplicate", `{"tool_name":"drop_db","tool_name":"read_doc"}`, `the key "tool_name" two times`},
		{"nested parameters duplicate", `{"parameters":{"amount":10000,"amount":10}}`, `the key "amount" two times`},
		{"duplicate inside array element", `{"parameters":{"edits":[{"a":1,"a":2}]}}`, `the key "a" two times`},
		{"sibling objects same key allowed", `{"a":{"x":1},"b":{"x":2}}`, ""},
		{"valid clean object", `{"tool_name":"read","parameters":{"amount":10}}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckDuplicateKeys([]byte(tc.raw), Options{MaxDepth: 32})
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestCheckDuplicateKeys_FoldCaseAndDepth(t *testing.T) {
	opts := Options{
		MaxDepth: 8,
		FoldCase: func(path []string) bool {
			return len(path) == 0 || (len(path) == 1 && strings.EqualFold(path[0], "context"))
		},
	}

	// Case-folded duplicate at top level -> rejected.
	if err := CheckDuplicateKeys([]byte(`{"tool_name":"drop_db","Tool_Name":"read_doc"}`), opts); err == nil {
		t.Fatal("case-folded top-level duplicate was allowed")
	}
	// Unicode fold (Kelvin sign U+212A folds to 'K' / 'k') at top level -> rejected.
	if err := CheckDuplicateKeys([]byte("{\"k\":1,\"\u212a\":2}"), opts); err == nil {
		t.Fatal("unicode-folded top-level duplicate was allowed")
	}
	// Case-folded duplicate inside context -> rejected.
	if err := CheckDuplicateKeys([]byte(`{"context":{"verified":1,"Verified":2}}`), opts); err == nil {
		t.Fatal("case-folded context duplicate was allowed")
	}
	// Case variants inside parameters -> allowed (exact duplicates still rejected).
	if err := CheckDuplicateKeys([]byte(`{"parameters":{"Path":"/a","path":"/b"}}`), opts); err != nil {
		t.Fatalf("case variants in parameters rejected: %v", err)
	}
	// Exceeding MaxDepth -> rejected.
	if err := CheckDuplicateKeys([]byte(`[[[[[[[[[1]]]]]]]]]`), opts); err == nil || !strings.Contains(err.Error(), "depth") {
		t.Fatalf("deep array err = %v, want depth error", err)
	}
}
