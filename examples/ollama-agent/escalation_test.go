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
