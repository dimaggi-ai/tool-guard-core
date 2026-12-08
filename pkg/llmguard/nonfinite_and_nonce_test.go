package llmguard

import (
	"math"
	"strings"
	"testing"
)

func TestVerdictNonFiniteConfidenceFailsClosed(t *testing.T) {
	for _, conf := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		got := verdict("safe", conf, []string{"weapons", "self_harm"})
		if got != "ambiguous" {
			t.Errorf("verdict(safe, %v) = %q, want ambiguous (fail-closed)", conf, got)
		}
	}
}

func TestRandomDelimiterNonceIsUniqueAndRandom(t *testing.T) {
	n1, err := randomDelimiterNonce()
	if err != nil {
		t.Fatalf("randomDelimiterNonce #1: %v", err)
	}
	n2, err := randomDelimiterNonce()
	if err != nil {
		t.Fatalf("randomDelimiterNonce #2: %v", err)
	}
	if len(n1) != 32 || len(n2) != 32 {
		t.Fatalf("expected 32 hex chars (128-bit nonce), got %d and %d", len(n1), len(n2))
	}
	if n1 == n2 {
		t.Fatalf("expected distinct per-call nonces, got identical %q", n1)
	}
	c := NewClassifier(nil, "gemma4:e4b", []string{"weapons"})
	sys := c.systemPromptWithMarkers("<<<START_"+n1+">>>", "<<<END_"+n1+">>>")
	if !strings.Contains(sys, "<<<END_"+n1+">>>") {
		t.Errorf("system prompt missing per-call closing marker")
	}
	if strings.Contains(sys, "b3f2a98c") {
		t.Errorf("system prompt still contains legacy hardcoded delimiter")
	}
}
