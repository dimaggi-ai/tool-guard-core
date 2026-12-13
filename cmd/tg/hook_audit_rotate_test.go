package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/audit"
)

const testRotateBytes = 6000

func rotatingAppend(t *testing.T, path string, rotate int64, id string) error {
	t.Helper()
	return hookAuditLog{path: path, rotateBytes: rotate}.append(auditEnv(id), nil, nil, "allow", "ok")
}

func appendRotating(t *testing.T, path string, rotate int64, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := rotatingAppend(t, path, rotate, fmt.Sprintf("env-%d", i)); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
}

// verifyWholeSet is what tg verify does: the whole rotation set from genesis.
func verifyWholeSet(t *testing.T, path string) *audit.StreamReport {
	t.Helper()
	set, err := openVerifiedAuditFileSet(path, &auditVerificationFlags{})
	if err != nil {
		t.Fatal(err)
	}
	defer set.close()
	return set.report
}

func siblingsOf(t *testing.T, path string) []string {
	t.Helper()
	s, err := audit.RotatedSiblings(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestHookAuditRotation: with -audit-rotate-bytes the log moves to numbered
// segments below the limit, each ending at a record boundary, and the whole
// set verifies as one chain.
func TestHookAuditRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	appendRotating(t, path, testRotateBytes, 40)
	sibs := siblingsOf(t, path)
	if len(sibs) < 3 {
		t.Fatalf("want several segments, got %v", sibs)
	}
	for _, p := range append(sibs, path) {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if len(data) >= testRotateBytes || len(data) == 0 || data[len(data)-1] != '\n' {
			t.Errorf("%s: %d bytes, want 1..%d ending in LF", p, len(data), testRotateBytes-1)
		}
	}
	rep := verifyWholeSet(t, path)
	if !rep.Intact || rep.Records != 40 {
		t.Fatalf("whole set: %+v", rep)
	}
}

// TestHookAuditRotationPrune: tg prune refuses a rotated hook log, and the
// steps its message gives (concatenate the segments oldest first, then the
// active file) produce one file that verifies and prunes.
func TestHookAuditRotationPrune(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	appendRotating(t, path, testRotateBytes, 40)
	now := time.Now().Add(48 * time.Hour)
	code, msg := pruneRun(t, now, "-file", path, "-out", path+".pruned", "-older-than", "24h", "-closed")
	if code == 0 || !strings.Contains(msg, "concatenate") {
		t.Fatalf("rotated log: %d %s", code, msg)
	}
	var whole []byte
	for _, p := range append(siblingsOf(t, path), path) {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		whole = append(whole, data...)
	}
	joined := filepath.Join(t.TempDir(), "joined.jsonl")
	if err := os.WriteFile(joined, whole, 0o600); err != nil {
		t.Fatal(err)
	}
	if rep := verifyWholeSet(t, joined); !rep.Intact || rep.Records != 40 {
		t.Fatalf("joined: %+v", rep)
	}
	code, msg = pruneRun(t, now, "-file", joined, "-out", joined+".pruned", "-older-than", "24h", "-closed")
	if code != 0 || !strings.Contains(msg, "remove 40 records") {
		t.Fatalf("joined prune: %d %s", code, msg)
	}
}

// TestHookAuditRotationChecks: the per-call check catches an edit in the
// active segment and in the record the active segment links to; an edit in
// an older record is left to tg verify, which catches it.
func TestHookAuditRotationChecks(t *testing.T) {
	edit := func(t *testing.T, p string, last bool) {
		t.Helper()
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
		i := 0
		if last {
			i = len(lines) - 1
		}
		lines[i] = bytes.Replace(lines[i], []byte(`"decision_reason":"ok"`), []byte(`"decision_reason":"ko"`), 1)
		if err := os.WriteFile(p, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	setup := func(t *testing.T) (string, []string) {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		appendRotating(t, path, testRotateBytes, 20)
		return path, siblingsOf(t, path)
	}
	t.Run("active", func(t *testing.T) {
		path, _ := setup(t)
		edit(t, path, false)
		if err := rotatingAppend(t, path, testRotateBytes, "x"); err == nil {
			t.Fatal("append after an edit in the active segment")
		}
	})
	t.Run("newest segment tail", func(t *testing.T) {
		path, sibs := setup(t)
		edit(t, sibs[len(sibs)-1], true)
		if err := rotatingAppend(t, path, testRotateBytes, "x"); err == nil {
			t.Fatal("append after an edit in the record the active segment links to")
		}
	})
	t.Run("older record", func(t *testing.T) {
		path, sibs := setup(t)
		edit(t, sibs[0], false)
		if err := rotatingAppend(t, path, testRotateBytes, "x"); err != nil {
			t.Fatalf("the per-call check reads the active segment only: %v", err)
		}
		if rep := verifyWholeSet(t, path); rep.Intact {
			t.Fatal("tg verify missed an edit in the first segment")
		}
	})
	t.Run("rotation off reads the whole set", func(t *testing.T) {
		path, sibs := setup(t)
		edit(t, sibs[0], false)
		err := rotatingAppend(t, path, 0, "x")
		if err == nil || !strings.Contains(err.Error(), "numbered segments") {
			t.Fatalf("append without rotation after an edit in the first segment: %v", err)
		}
	})
	t.Run("planted segment", func(t *testing.T) {
		path, sibs := setup(t)
		if err := os.WriteFile(fmt.Sprintf("%s.%d", path, len(sibs)+5), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := rotatingAppend(t, path, testRotateBytes, "x"); err == nil || !strings.Contains(err.Error(), "gap") {
			t.Fatalf("append with a planted segment: %v", err)
		}
	})
	t.Run("deleted segment", func(t *testing.T) {
		path, sibs := setup(t)
		if len(sibs) < 2 {
			t.Skip("needs two segments")
		}
		if err := os.Remove(sibs[0]); err != nil {
			t.Fatal(err)
		}
		if err := rotatingAppend(t, path, testRotateBytes, "x"); err == nil {
			t.Fatal("append with the first segment deleted")
		}
	})
}

// TestHookAuditRotationRecovery: a rotation that stopped after the rename
// leaves no active file, or an empty one; the next append replays the set
// and continues the chain.
func TestHookAuditRotationRecovery(t *testing.T) {
	for _, mode := range []string{"missing", "empty"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.jsonl")
			appendRotating(t, path, testRotateBytes, 12)
			sibs := siblingsOf(t, path)
			if err := os.Rename(path, fmt.Sprintf("%s.%d", path, len(sibs)+1)); err != nil {
				t.Fatal(err)
			}
			if mode == "empty" {
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			appendRotating(t, path, testRotateBytes, 3)
			if rep := verifyWholeSet(t, path); !rep.Intact || rep.Records != 15 {
				t.Fatalf("whole set: %+v", rep)
			}
		})
	}
}

// TestHookAuditRotationSeparator: a segment another writer left without a
// final LF still joins the next record at a line boundary.
func TestHookAuditRotationSeparator(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	appendRotating(t, path, 0, 3)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".1", bytes.TrimRight(data, "\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	appendRotating(t, path, testRotateBytes, 2)
	if rep := verifyWholeSet(t, path); !rep.Intact || rep.Records != 5 {
		t.Fatalf("whole set: %+v", rep)
	}

	// The active file without a final LF is closed with one before it moves.
	path2 := filepath.Join(t.TempDir(), "audit.jsonl")
	appendRotating(t, path2, 0, 2)
	data, err = os.ReadFile(path2)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path2, bytes.TrimRight(data, "\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	appendRotating(t, path2, int64(len(data)), 1)
	seg, err := os.ReadFile(path2 + ".1")
	if err != nil {
		t.Fatalf("the log did not rotate: %v", err)
	}
	if seg[len(seg)-1] != '\n' {
		t.Fatal("the rotated segment does not end in LF")
	}
	if rep := verifyWholeSet(t, path2); !rep.Intact || rep.Records != 3 {
		t.Fatalf("whole set: %+v", rep)
	}
}

// TestHookAuditRotationMigrates: an existing log over the limit is verified
// once in full and then moved to the first segment.
func TestHookAuditRotationMigrates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	appendRotating(t, path, 0, 30)
	appendRotating(t, path, testRotateBytes, 1)
	sibs := siblingsOf(t, path)
	if len(sibs) != 1 {
		t.Fatalf("segments %v", sibs)
	}
	if rep := verifyWholeSet(t, path); !rep.Intact || rep.Records != 31 {
		t.Fatalf("whole set: %+v", rep)
	}
}

// TestHookAuditRotationConcurrent: parallel appends that cross the limit do
// not fork the chain or lose a segment.
func TestHookAuditRotationConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	const n = 24
	var wg sync.WaitGroup
	var mu sync.Mutex
	written := 0
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			l := hookAuditLog{path: path, rotateBytes: testRotateBytes}
			if l.append(auditEnv(fmt.Sprint(i)), nil, nil, "allow", "ok") == nil {
				mu.Lock()
				written++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if written == 0 {
		t.Fatal("no records written")
	}
	if rep := verifyWholeSet(t, path); !rep.Intact || rep.Records != written {
		t.Fatalf("whole set: %+v, %d written", rep, written)
	}
}

// TestHookAuditRotateFlag: the flag takes 0 or more and needs -audit-log;
// tg protect installs the hook with it.
func TestHookAuditRotateFlag(t *testing.T) {
	args := claudeHookArgs(protectPaths{policy: "/p", state: "/s", backup: "/b", audit: "/a/audit.jsonl"})
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-audit-log /a/audit.jsonl -audit-rotate-bytes "+protectAuditRotateBytes) {
		t.Fatalf("protect hook args: %s", joined)
	}
}
