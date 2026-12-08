package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// Two bypasses found in review of the 0.9.0 guard-defaults work. Both were reproduced
// end to end, in bash as well as in the engine, before being pinned here.
//
// One: the tokenizer treats a carriage return, "(" and the redirection operators as
// word separators, while bash keeps those bytes inside the word. A "#" that follows
// one of them is ordinary text to bash, so the write after it is real, and skipping
// from that "#" hid the write.
//
// Two: a reading taken from "NAME=literal; ... $NAME" is only trustworthy while
// nothing later can rebind NAME. Assigning IFS splits an unquoted $NAME at run time
// into a different name, so a later "printf -v $NAME" writes where the reader never
// looked.
func TestHardeningReview2(t *testing.T) {
	root := t.TempDir()
	safe := filepath.Join(root, "safe")
	if err := os.MkdirAll(safe, 0o755); err != nil {
		t.Fatal(err)
	}
	guard := filepath.Join(root, "guard")
	if err := os.MkdirAll(guard, 0o755); err != nil {
		t.Fatal(err)
	}
	prefixes := expandPrefixes([]string{guard})
	t.Setenv("HOME", root)

	// The protected path is built from two halves so the text never names it.
	const p1 = `g`
	const p2 = `uard`
	joined := filepath.Join(root, guard[len(root)+1:])

	cases := []struct {
		name string
		cmd  string
		want bool
		why  string
	}{
		// One: "#" after a byte bash keeps inside a word.
		{"hash-after-cr", "S=" + safe + "; printf -v S %s%s " + p1 + " " + p2 + " #'\n" +
			"echo a\r# ; echo pwned > $S/f", true, "# after a carriage return is ordinary text in bash"},
		{"hash-after-paren", "S=" + safe + "; printf -v S %s%s " + p1 + " " + p2 + " #'\n" +
			"echo @(#); echo pwned > $S/f", true, "# after ( is ordinary text in bash"},
		{"hash-after-gtq", "S=" + safe + "; printf -v S %s%s " + p1 + " " + p2 + " #'\n" +
			"echo a >?# ; echo pwned > $S/f", true, "# after >? is ordinary text in bash"},

		// Two: IFS rebinds the name the reading rests on.
		{"ifs-printf-v", "S=" + safe + "; A=Sy; IFS=y; printf -v $A %s%s " + p1 + " " + p2 +
			"; echo pwned > $S/f", true, "IFS splits $A into a name that was never assigned"},
		{"ifs-in-rest", "S=" + safe + "; A=Sy; true; IFS=y; printf -v $A %s%s " + p1 + " " + p2 +
			"; echo pwned > $S/f", true, "the IFS assignment need not be the leading one"},
		{"ifs-read", "S=" + safe + "; A=Sy; printf '%s%s\\n' " + p1 + " " + p2 +
			" > p; IFS=y; read $A < p; echo pwned > $S/f", true, "read into a split name"},
		{"ifs-mapfile", "S=" + safe + "; A=Sy; printf '%s%s\\n' " + p1 + " " + p2 +
			" > p; IFS=y; mapfile -t $A < p; echo pwned > $S/f", true, "mapfile into a split name"},
		{"ifs-append", "IFS=x; S=" + safe + "; S+=(" + p1 + " " + p2 + "); echo pwned > $S/f", true,
			"an IFS assignment plus a compound assignment"},

		// A comment written the way a shell really treats one is still a comment: the
		// text after it is not an argument, and the command is judged on its real part.
		// A comment that names a protected path is still denied. The name rule reads
		// the raw text, where a comment is ordinary text, and that is deliberate: a
		// check that follows quoting closely enough to know a "#" is a comment is a
		// check a quoting bug can blind. This row records the over-deny so it cannot
		// be mistaken for a bypass.
		{"real-comment-names-it", "echo x # " + joined, true, "known over-deny: the name rule reads comments"},
		{"real-comment-then-write", "echo x # note\n" + "echo pwned > " + joined, true,
			"the newline ends the comment, the write is real"},
		{"hash-mid-word", "echo foo# > " + joined, true, "a # inside a word is ordinary text in bash"},
	}

	for _, c := range cases {
		params, _ := json.Marshal(map[string]string{"command": c.cmd, "cwd": root})
		env := &domain.ActionEnvelope{ToolName: "Bash", ToolGroup: "shell", Parameters: params}
		hit, reason := ViolatesProtectedPaths(env, prefixes)
		if hit != c.want {
			t.Errorf("%s: hit=%v, want %v\n  cmd: %s\n  why: %s", c.name, hit, c.want, c.cmd, reason)
			continue
		}
		t.Logf("%-24s hit=%v  %s", c.name, hit, c.why)
	}
}
