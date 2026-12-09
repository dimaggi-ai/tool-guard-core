package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestPubUnitCombinedHunk(t *testing.T) {
	for line, want := range map[string][2]int{
		"@@@ -1,2 -1,2 +1,3 @@@":           {2, 3},
		"@@@ -1 -1 +1 @@@":                 {2, 1},
		"@@@ -1 -1 +1,0 @@@":               {2, 0},
		"@@@@ -1,2 -1,2 -3 +1,7 @@@@ fn()": {3, 7},
		"@@@ -1,2 -1,2 +1,x @@@":           {0, 0},
		"@@@ -1,2 -1,2 +1,-4 @@@":          {0, 0},
		"@@@ -1,2 +1,3 @@@":                {0, 0},
		"@@@ -1,2 +1,2 +1,3 @@@":           {0, 0},
		"@@@ -1,2 -1,2 -1,3 @@@":           {0, 0},
		"@@@":                              {0, 0},
		"@@@ text":                         {0, 0},
		"@@@x -1,2 -1,2 +1,3 @@@":          {0, 0},
		"@@ -1,2 +1,3 @@":                  {0, 0},
		"@@@@ -1 -1 +1 @@@@":               {0, 0},
	} {
		p, n := combinedHunk(line)
		if p != want[0] || n != want[1] {
			t.Errorf("combinedHunk(%q) = (%d, %d), want %v", line, p, n, want)
		}
	}
}

// A merge commit's combined diff: only a line that every parent lacks is what
// the merge adds.
func TestPubUnitParseCombinedDiff(t *testing.T) {
	out := strings.Join([]string{
		"commit 1111111111111111111111111111111111111111",
		"",
		"diff --cc a.txt",
		"index aaaaaaa,bbbbbbb..ccccccc",
		"--- a/a.txt",
		"+++ b/a.txt",
		"@@@ -1,2 -1,2 +1,5 @@@",
		"  context",
		"++added by the merge",
		"+ from the second parent",
		" +from the first parent",
		"--dropped by the merge",
		"- dropped from the first parent",
		"+++++ b/not-a-header",
		`\ No newline at end of file`,
		"--- removed after the last result line",
		"diff --git a/b.txt b/b.txt",
		"index 1111111..2222222 100644",
		"--- a/b.txt",
		"+++ b/b.txt",
		"@@ -0,0 +1 @@",
		"+plain",
		"",
	}, "\n")
	files, order, binaries, bad := parseAddedDiffLines([]byte(out))
	if bad || len(binaries) != 0 {
		t.Fatalf("bad = %v, binaries = %v", bad, binaries)
	}
	if want := []string{"a.txt", "b.txt"}; !reflect.DeepEqual(order, want) {
		t.Fatalf("order = %q, want %q", order, want)
	}
	if want := []string{"added by the merge", "+++ b/not-a-header"}; !reflect.DeepEqual(files["a.txt"], want) {
		t.Errorf("a.txt lines = %q, want %q", files["a.txt"], want)
	}
	if want := []string{"plain"}; !reflect.DeepEqual(files["b.txt"], want) {
		t.Errorf("b.txt lines = %q, want %q", files["b.txt"], want)
	}
}

// A combined hunk that ends early (fewer lines than its header says) does
// not swallow the next file.
func TestPubUnitParseCombinedDiffShortHunk(t *testing.T) {
	out := strings.Join([]string{
		"diff --cc a.txt",
		"+++ b/a.txt",
		"@@@ -1 -1 +1,9 @@@",
		"++one",
		"diff --git a/b.txt b/b.txt",
		"+++ b/b.txt",
		"@@ -0,0 +1 @@",
		"+two",
	}, "\n")
	files, _, _, _ := parseAddedDiffLines([]byte(out))
	if !reflect.DeepEqual(files["a.txt"], []string{"one"}) || !reflect.DeepEqual(files["b.txt"], []string{"two"}) {
		t.Errorf("files = %q", files)
	}
}

// A binary file the merge commit itself changes has no name in the combined
// diff, so the scan is incomplete, not clean.
func TestPubUnitParseCombinedBinary(t *testing.T) {
	out := "diff --cc a.bin\nindex aaaaaaa,bbbbbbb..ccccccc\nBinary files differ\n"
	if _, _, binaries, bad := parseAddedDiffLines([]byte(out)); !bad || len(binaries) != 0 {
		t.Errorf("bad = %v, binaries = %v, want bad", bad, binaries)
	}
}

// An octopus merge (three parents) that adds a key of its own.
func TestPubStateOctopusMergeAddsKey(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, map[string]string{"a.txt": "base\n"})
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	base := strings.TrimSpace(publishGit(t, dir, "rev-parse", "HEAD"))
	for _, b := range []string{"one", "two"} {
		publishGit(t, dir, "checkout", "-q", "-b", b, base)
		publishWrite(t, dir, b+".txt", b+"\n")
		publishGit(t, dir, "add", "-A")
		publishGit(t, dir, "commit", "-q", "-m", b)
	}
	publishGit(t, dir, "checkout", "-q", "-b", "top", base)
	publishGit(t, dir, "merge", "-q", "--no-commit", "one", "two")
	publishWrite(t, dir, "a.txt", "base\ntoken = "+publishTestKey()+"\n")
	publishGit(t, dir, "add", "-A")
	publishGit(t, dir, "commit", "-q", "-m", "octopus")
	v, _ := publishVerdictOf(t, dir, "git push", nil, true)
	if v == nil || v.Status != "found" || len(v.Findings) != 1 || v.Findings[0].File != "a.txt" {
		t.Fatalf("verdict = %+v, want found in a.txt", v)
	}
}

// A clean merge of two unpushed branches adds no line of its own: the key a
// branch commit holds is found once, under that commit's file.
func TestPubStateMergeOfBranchWithKey(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, map[string]string{"a.txt": "base\n"})
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	base := strings.TrimSpace(publishGit(t, dir, "rev-parse", "HEAD"))
	publishGit(t, dir, "checkout", "-q", "-b", "side", base)
	publishWrite(t, dir, "k.txt", "token = "+publishTestKey()+"\n")
	publishGit(t, dir, "add", "-A")
	publishGit(t, dir, "commit", "-q", "-m", "side")
	publishGit(t, dir, "checkout", "-q", "-b", "top", base)
	publishWrite(t, dir, "c.txt", "clean\n")
	publishGit(t, dir, "add", "-A")
	publishGit(t, dir, "commit", "-q", "-m", "top")
	publishGit(t, dir, "merge", "-q", "--no-ff", "-m", "merge", "side")
	v, _ := publishVerdictOf(t, dir, "git push", nil, true)
	if v == nil || v.Status != "found" || len(v.Findings) != 1 || v.Findings[0].File != "k.txt" {
		t.Fatalf("verdict = %+v, want one finding in k.txt", v)
	}
}
