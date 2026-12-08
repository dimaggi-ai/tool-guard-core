package audit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// TestChainVerifier_MixedCanonicalVersionChain. One audit file can carry
// records written before and after a canonical version upgrade: the operator
// upgrades the binary in place and keeps appending. An upgrade inside a chain
// must verify (a downgrade must not, which TestJudgeChainVersionOrder pins),
// and it must verify across all three readable versions, because the live
// integration has records in each of them.
func TestChainVerifier_MixedCanonicalVersionChain(t *testing.T) {
	base := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	var lines [][]byte
	prev := ""
	mk := func(id, version string, i int, withJudge bool) {
		t.Helper()
		tr := domain.DecisionTrace{
			TraceID: id, EnvelopeID: "env-" + id, SessionID: "mixed",
			Timestamp: base.Add(time.Duration(i) * time.Second),
			Decision:  domain.DecisionAllowed, ActionTaken: domain.ActionAllowed,
			PreviousTraceHash: prev,
		}
		switch version {
		case "v1":
			// A v1 record carries no marker at all: an absent _canonical_v
			// means the immutable v1 projection.
		default:
			tr.CanonicalVersion = version
			tr.SchemaVersion = version
			if err := StampProvenance(&tr, "v0.9.0-test", "sha256:"+strings.Repeat("a", 64)); err != nil {
				t.Fatal(err)
			}
		}
		if withJudge {
			tr.JudgeEvaluations = goldenJudgeRecords()
		}
		h, err := ComputeCanonicalTraceHash(&tr)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		tr.TraceHash = h
		line, err := json.Marshal(&tr)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
		prev = h
	}
	mk("v1-record", "v1", 0, false)
	mk("v2-record", "v2", 1, false)
	mk("v3-record", "v3", 2, true)

	if rep := verifyLines(t, lines); !rep.Intact {
		t.Fatalf("v1 to v2 to v3 in one chain rejected: %+v", rep)
	}
}

// TestCanonicalHash_RejectsV2StampWithoutProvenance pins what the strict v2
// encoder does with a record that claims to be v2 but carries none of the
// provenance the v2 shape requires. Such records exist in the wild: the live
// integration's rotated archive (46,693 records, 2026-11-12 onward) has
// "_canonical_v": "v2" on every record and no schema_version, engine_version
// or policy_set_hash at all, written by a build that stamped the version
// before provenance stamping existed. It does not verify, and it is not
// quietly re-read as v1: reading it as v1 would let someone strip
// engine_version and policy_set_hash out of a genuine v2 record and still
// have the chain verify, which is a downgrade attack on the evidence. The
// honest handling is a documented waiver over that range of history, not a
// looser verifier.
func TestCanonicalHash_RejectsV2StampWithoutProvenance(t *testing.T) {
	tr := domain.DecisionTrace{
		TraceID: "legacy", EnvelopeID: "env-legacy",
		Timestamp: time.Date(2026, 11, 12, 15, 5, 1, 0, time.UTC),
		Decision:  domain.DecisionAllowed, ActionTaken: domain.ActionAllowed,
		CanonicalVersion: canonicalTraceVersionV2,
	}
	_, err := ComputeCanonicalTraceHash(&tr)
	if err == nil {
		t.Fatal("a record stamped v2 without provenance hashed; the v2 shape requires provenance")
	}
	if !strings.Contains(err.Error(), `requires schema_version`) {
		t.Fatalf("error = %v, want the v2 provenance requirement", err)
	}

	// The same record read as v1 (no marker) does verify, which is what makes
	// the stamped-but-incomplete form a distinct, documented case rather than
	// something a flag can silently absorb.
	tr.CanonicalVersion = ""
	if _, err := ComputeCanonicalTraceHash(&tr); err != nil {
		t.Fatalf("the same fields without a v2 marker must verify as v1: %v", err)
	}
}
