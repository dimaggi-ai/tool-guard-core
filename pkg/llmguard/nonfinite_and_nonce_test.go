package llmguard

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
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

// The request carries a fresh marker for each call, the same one in the system
// and the user message. The recorded template holds a placeholder, so its hash
// stays the same from call to call.
func TestClassifyPromptSendsFreshMarkerAndStableTemplate(t *testing.T) {
	var sent []ChatRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req ChatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
		}
		sent = append(sent, req)
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":"{\"category\":\"safe\",\"confidence\":0.9}"},"done":true}`))
	}))
	defer srv.Close()

	c := NewClassifier(NewClient(srv.URL), "gemma4:e4b", []string{"weapons"})
	before := c.PromptTemplate(false)
	marker := regexp.MustCompile(`<<<TGCLASSIFY_PROMPT_END_([0-9a-f]{32})>>>`)
	var nonces []string
	for range 2 {
		if _, err := c.ClassifyPrompt(context.Background(), "hello", ""); err != nil {
			t.Fatalf("ClassifyPrompt: %v", err)
		}
		msgs := sent[len(sent)-1].Messages
		sys, user := marker.FindStringSubmatch(msgs[0].Content), marker.FindStringSubmatch(msgs[1].Content)
		if sys == nil || user == nil || sys[1] != user[1] {
			t.Fatalf("system and user markers differ: %v, %v", sys, user)
		}
		nonces = append(nonces, sys[1])
	}
	if nonces[0] == nonces[1] {
		t.Errorf("two calls used the same marker %q", nonces[0])
	}
	if after := c.PromptTemplate(false); after != before || !strings.Contains(after, "{{nonce}}") || marker.MatchString(after) {
		t.Errorf("the recorded template must hold the placeholder and no marker from a call")
	}
}
