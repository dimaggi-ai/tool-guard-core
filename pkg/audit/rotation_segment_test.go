package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func joinLines(lines [][]byte) []byte {
	return append(bytes.Join(lines, []byte("\n")), '\n')
}

func writeSegment(t *testing.T, path string, data []byte) *os.File {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// TestRotatedSiblings: the numbered segments a rotating writer makes are
// listed oldest first; a gap, another spelling of a number, or a segment
// that is not a regular file is an error.
func TestRotatedSiblings(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "decisions.jsonl")
	if got, err := RotatedSiblings(active); err != nil || len(got) != 0 {
		t.Fatalf("no segments: %v %v", got, err)
	}
	for _, name := range []string{"decisions.jsonl.2", "decisions.jsonl.1", "decisions.jsonl.10", "decisions.jsonl.lock", "decisions.jsonl.judge-key"} {
		writeRotationFixture(t, filepath.Join(dir, name))
	}
	if _, err := RotatedSiblings(active); err == nil || !strings.Contains(err.Error(), "gap") {
		t.Fatalf("1, 2, 10: want a gap error, got %v", err)
	}
	for i := 3; i <= 9; i++ {
		writeRotationFixture(t, filepath.Join(dir, "decisions.jsonl."+string(rune('0'+i))))
	}
	got, err := RotatedSiblings(active)
	if err != nil || len(got) != 10 || got[0] != active+".1" || got[1] != active+".2" || got[9] != active+".10" {
		t.Fatalf("1..10: %v %v", got, err)
	}

	for _, bad := range []string{"decisions.jsonl.011", "decisions.jsonl.+11", "decisions.jsonl.0", "decisions.jsonl.-1"} {
		p := filepath.Join(dir, bad)
		writeRotationFixture(t, p)
		if _, err := RotatedSiblings(active); err == nil || !strings.Contains(err.Error(), "not named") {
			t.Errorf("%s: want a name error, got %v", bad, err)
		}
		os.Remove(p)
	}

	if runtime.GOOS != "windows" {
		if err := os.Symlink(active+".1", active+".11"); err != nil {
			t.Fatal(err)
		}
		if _, err := RotatedSiblings(active); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("symlink segment: want an error, got %v", err)
		}
	}
}

// TestSegmentTailAndChainSegment: the tail of a closed segment starts the
// verification of the next one, which must link to it.
func TestSegmentTailAndChainSegment(t *testing.T) {
	lines := fieldsChain(t, CanonicalTraceVersion, 5, nil)
	dir := t.TempDir()
	first := writeSegment(t, filepath.Join(dir, "log.1"), joinLines(lines[:3]))

	hash, version, err := SegmentTail(first)
	if err != nil {
		t.Fatal(err)
	}
	whole, err := VerifyChainFromReader(bytes.NewReader(joinLines(lines[:3])))
	if err != nil || !whole.Intact || hash != whole.Tail || version != CanonicalTraceVersion {
		t.Fatalf("tail %q %q, chain %+v %v", hash, version, whole, err)
	}

	rep, err := VerifyChainSegment(bytes.NewReader(joinLines(lines[3:])), hash, version)
	if err != nil || !rep.Intact || rep.Records != 2 {
		t.Fatalf("next segment: %+v %v", rep, err)
	}
	// The same records after another tail, and from genesis, do not link.
	rep, _ = VerifyChainSegment(bytes.NewReader(joinLines(lines[3:])), "sha256:"+strings.Repeat("0", 64), version)
	if rep.Intact {
		t.Fatal("a segment linked to another tail verified")
	}
	rep, _ = VerifyChainSegment(bytes.NewReader(joinLines(lines[3:])), "", "")
	if rep.Intact {
		t.Fatal("a segment verified as a chain from genesis")
	}
	// An edit inside the next segment is caught.
	edited := editRecord(t, lines[4], func(m map[string]any) { m["decision_reason"] = "allowed" })
	rep, _ = VerifyChainSegment(bytes.NewReader(joinLines([][]byte{lines[3], edited})), hash, version)
	if rep.Intact {
		t.Fatal("an edited record in the segment verified")
	}

	// Trailing blank lines and CRLF after the last record are framing.
	crlf := writeSegment(t, filepath.Join(dir, "log.2"), append(joinLines(lines[:3]), "\r\n\n"...))
	if h, _, err := SegmentTail(crlf); err != nil || h != hash {
		t.Fatalf("CRLF tail: %q %v", h, err)
	}
	// No final LF.
	bare := writeSegment(t, filepath.Join(dir, "log.3"), bytes.Join(lines[:3], []byte("\n")))
	if h, _, err := SegmentTail(bare); err != nil || h != hash {
		t.Fatalf("tail without LF: %q %v", h, err)
	}
}

// TestSegmentTailRejects: an empty segment, an edited last record and a last
// line that is not a record give no tail.
func TestSegmentTailRejects(t *testing.T) {
	lines := fieldsChain(t, CanonicalTraceVersion, 3, nil)
	dir := t.TempDir()
	cases := map[string][]byte{
		"empty":   nil,
		"blank":   []byte("\n\n"),
		"edited":  joinLines([][]byte{lines[0], lines[1], editRecord(t, lines[2], func(m map[string]any) { m["decision_reason"] = "allowed" })}),
		"garbage": joinLines([][]byte{lines[0], []byte(`{"x":`)}),
		"partial": append(joinLines(lines[:2]), lines[2][:len(lines[2])/2]...),
	}
	for name, data := range cases {
		f := writeSegment(t, filepath.Join(dir, name), data)
		if h, _, err := SegmentTail(f); err == nil {
			t.Errorf("%s: got tail %q, want an error", name, h)
		}
	}
}
