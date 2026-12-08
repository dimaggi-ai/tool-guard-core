package main

import (
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// A rule that cites legislation gives the agent its rule id and the concrete
// objection, never the text of the law. A rule written for the agent keeps
// its excerpt as the reason.
func TestHookReasonNamesRuleNotLegislation(t *testing.T) {
	law := domain.Citation{DocumentID: "EU-AI-ACT-2024-1689", Section: "Article 14 — Human oversight", Excerpt: "High-risk AI systems shall be designed ..."}
	own := domain.Citation{DocumentID: "SEC-SECRETS", Section: "1", Excerpt: "Credentials may not leave the workstation."}
	floor := domain.RuleResult{RuleID: "rule-unknown-escalate", RuleName: "unrecognized actions", Matched: true, Effect: domain.EffectEscalate, Citation: law,
		Details: `reversibility cannot be established: "python3 -": the classifier does not recognise the program "python3"`}
	cases := []struct {
		name string
		r    domain.EvaluationResult
		want string
	}{
		{"law citation with detail", domain.EvaluationResult{ActionTaken: domain.ActionEscalated, Decision: domain.DecisionEscalated,
			AppliedRuleResults: []domain.RuleResult{floor}, AppliedPrimaryCitation: &law},
			`rule-unknown-escalate: reversibility cannot be established: "python3 -": the classifier does not recognise the program "python3"`},
		{"law citation without detail", domain.EvaluationResult{ActionTaken: domain.ActionEscalated, Decision: domain.DecisionEscalated,
			SuggestedResponse:  "A human must approve it.",
			AppliedRuleResults: []domain.RuleResult{{RuleID: "rule-floor-self-protection", Matched: true, Citation: law}}, AppliedPrimaryCitation: &law},
			"rule-floor-self-protection: A human must approve it."},
		{"own citation", domain.EvaluationResult{ActionTaken: domain.ActionDenied, Decision: domain.DecisionDenied,
			AppliedRuleResults: []domain.RuleResult{{RuleID: "rule-secret-in-egress", Matched: true, Citation: own}}, AppliedPrimaryCitation: &own},
			"Credentials may not leave the workstation."},
		{"law citation through the raw decision", domain.EvaluationResult{ActionTaken: domain.ActionEscalated, Decision: domain.DecisionEscalated,
			RuleResults: []domain.RuleResult{floor}, PrimaryCitation: &law},
			`rule-unknown-escalate: reversibility cannot be established: "python3 -": the classifier does not recognise the program "python3"`},
	}
	for _, c := range cases {
		if got := hookReason(&c.r); got != c.want {
			t.Errorf("%s: reason %q, want %q", c.name, got, c.want)
		}
	}
	for _, c := range []domain.Citation{
		{DocumentID: "eu-ai-act-2024-1689"},
		{DocumentTitle: "Regulation (EU) 2024/1689 (EU AI Act)"},
		{Section: "Article 14 — Human oversight"},
	} {
		if !citationQuotesLegislation(c) {
			t.Errorf("%+v is not read as legislation", c)
		}
	}
	if citationQuotesLegislation(own) {
		t.Error("an own policy citation is read as legislation")
	}
}
