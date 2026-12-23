package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProxyEscalation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/evaluate" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, `{"decision":"escalated","action_taken":"escalated"}`)
	}))
	defer server.Close()

	got, err := evaluate(server.URL, envelope{})
	if err != nil || got == nil || got.Decision != "escalated" || got.ActionTaken != "escalated" {
		t.Fatalf("expected escalation, got %+v, error %v", got, err)
	}
}

// The proxy answers a rate limit and an internal failure with a denial in the
// body. An error status without a decision is an error, never a decision.
func TestProxyErrorStatus(t *testing.T) {
	denial := `{"decision":"denied","action_taken":"denied"}`
	for _, tc := range []struct {
		status int
		body   string
		denied bool
	}{
		{http.StatusTooManyRequests, denial, true},
		{http.StatusInternalServerError, denial, true},
		{http.StatusServiceUnavailable, denial, true},
		{http.StatusInternalServerError, `{"error":"broken"}`, false},
		{http.StatusServiceUnavailable, "<html>unavailable</html>", false},
		{http.StatusBadGateway, denial, false},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			io.WriteString(w, tc.body)
		}))
		got, err := evaluate(server.URL, envelope{})
		server.Close()
		if tc.denied && (err != nil || got == nil || got.ActionTaken != "denied") {
			t.Errorf("status %d, body %s: got %+v, error %v, want the denial", tc.status, tc.body, got, err)
		}
		if !tc.denied && (err == nil || got != nil) {
			t.Errorf("status %d, body %s: got %+v, error %v, want an error", tc.status, tc.body, got, err)
		}
	}
}
