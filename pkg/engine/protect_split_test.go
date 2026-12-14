package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// split and csplit write names that start with their prefix: a prefix that
// a protected path in its directory starts with is denied (split IN ~/.bash
// can write ~/.bashrc), and so is a prefix or a suffix the check cannot
// read. $FILE in a split --filter text is the name of a piece, unless the
// filter sets FILE itself, so `split --filter='gzip > $FILE.gz'` is allowed
// and a filter that writes above the prefix is not. Before, the check read
// the prefix as the one path written.
func TestProtectSplitPrefixNames(t *testing.T) {
	root, home, prefixes := r17VarsEnv(t)
	prefixes = append(prefixes, home+"/.bashrc")
	if err := os.MkdirAll(filepath.FromSlash(root+"/out"), 0o755); err != nil {
		t.Fatal(err)
	}
	links := os.Symlink(filepath.FromSlash(home+"/.bashrc"), filepath.FromSlash(root+"/out/linkaa")) == nil &&
		os.Symlink(filepath.FromSlash(home+"/.bashrc"), filepath.FromSlash(root+"/out/lnkaa[c]")) == nil
	cases := []struct {
		cmd  string
		deny bool
	}{
		{`split -l 1 big.txt ~/.bash`, true},
		{`gsplit -l 1 big.txt ~/.bash`, true},
		{`split.exe -l 1 big.txt ~/.bash`, true},
		{`split -l 1 --additional-suffix=rc big.txt ~/.bash`, true},
		{`split -a 1 -l 1 big.txt ~/.claud`, true},
		{`split -a 1 -l 1 big.txt ~/.claud --filter='cat > $FILE/s'`, true},
		{`split -l 1 big.txt "$P"`, true},
		{`split -l 1 "$OPT" big.txt out/x`, true},
		{`split -l 1 --additional-suffix="$S" big.txt out/x`, true},
		{`split -Q big.txt ~/.bash`, true},
		{`split -n 2 big.txt ~/.bash`, true},
		{`split -n l/2 big.txt ~/.bash`, true},
		{`split -n "$N" big.txt ~/.bash`, true},
		{`split -n r/1/2 -n 2 big.txt ~/.bash`, true},
		{`csplit -f ~/.bash big.txt 1`, true},
		{`csplit --pref=~/.bash big.txt 1`, true},
		{`csplit -f out/x -b '/../../.claude/s%d' big.txt 1`, true},
		{`split -l 1 big.txt ~/.cache/x --filter='cat > $FILE/../../.claude/s'`, true},
		{`split -l 1 big.txt ~/.cache/x --filter='cat > ` + home + `/.claude/s'`, true},
		// An expansion outside quotes can be more words than one.
		{`split -l $P big.txt out/x`, true},
		{`split -l$P big.txt out/x`, true},
		{`csplit -f $P -f out/x big.txt 1`, true},
		// A filter that sets FILE writes to a name the check does not follow.
		{`split -l 1 big.txt out/x --filter='FILE=$(cat f); cat > "$FILE"'`, true},
		{`split -l 1 big.txt out/x --filter='read FILE < f; cat > "$FILE"'`, true},
		{`split -l 1 big.txt out/x --filter='for FILE in $(cat f); do cat > "$FILE"; done'`, true},
		// As in bash -c 'F=out/y; cat > "$F"', an assignment inside the
		// text is not followed.
		{`split -l 1 big.txt out/x --filter='FILE=out/y; cat > "$FILE"'`, true},
		// A shell removes the quotes and the backslash from a name, and
		// F{I,}LE is FILE FLE: each read sets FILE.
		{`split -l 1 big.txt out/x --filter="read F\ILE < f; cat > \$FILE"`, true},
		{`split -l 1 big.txt out/x --filter="read F\$'I'LE < f; cat > \$FILE"`, true},
		{`split -l 1 big.txt out/x --filter='read F{I,}LE < f; cat > "$FILE"'`, true},
		// After --, an expansion outside quotes can be the input and the
		// prefix.
		{`split -l 1 -- $P`, true},
		// An empty prefix: the suffix alone names the pieces.
		{`cd ~ && csplit -f '' -b '.bash%.0drc' big.txt 1`, true},
		// A suffix with a character a pattern reads.
		{`split -l 1 --additional-suffix='[' big.txt ~/.bash`, true},
		{`split -l 1 --additional-suffix='r[c]' big.txt ~/.bash`, true},
		// Launchers keep the rule (protect_launched.go).
		{`su -c 'split -l 1 big.txt ~/.bash'`, true},
		{`find . -exec split -l 1 {} ~/.bash \;`, true},

		{`split -l 1 big.txt ~/.cache/x`, false},
		{`split -l 1 big.txt ` + root + `/out/x`, false},
		{`split -l1 -dx big.txt out/x`, false},
		{`split -n l/4 --filter='gzip > $FILE.gz' big.txt`, false},
		{`gsplit -n l/4 --filter='gzip > $FILE.gz' big.txt`, false},
		{`split -l 1 big.txt ~/.cache/x --filter='cat > $FILE/s'`, false},
		{`split -l 1 big.txt ~/.cache/x --filt='cat > ${FILE}.gz'`, false},
		{`cat big.txt | split`, false},
		{`csplit -f out/x big.txt 1`, false},
		{`split -l 1 -- big.txt out/x`, false},
		{`split -l "$N" big.txt out/x`, false},
		{`csplit -f "$P" -f out/x big.txt 1`, false},
		{`split -l 1 --additional-suffix='[' big.txt out/x`, false},
		{`su -c 'split -l 1 big.txt out/x'`, false},
		// -n K/N writes chunk K to standard output, no piece.
		{`split -n r/1/2 big.txt ~/.bash`, false},
		{`split -nl/1/2 big.txt ~/.bash`, false},
		{`split --number=1/2 big.txt ~/.bash`, false},
	}
	for _, c := range cases {
		r17VarsCheck(t, prefixes, c.cmd, c.deny)
	}
	if links {
		r17VarsCheck(t, prefixes, `split -l 1 big.txt `+root+`/out/link`, true)
		// The piece lnkaa[c] is a link: the suffix [c] is a name, not a
		// pattern that matches lnkaac.
		r17VarsCheck(t, prefixes, `split -l 1 --additional-suffix='[c]' big.txt `+root+`/out/lnk`, true)
	} else {
		t.Log("no symbolic links: symlink row not run")
	}
	// The reason names the piece, not a word the check cannot read.
	for cmd, want := range map[string]string{
		`split -l 1 big.txt ~/.bash`:                        "a split piece whose name starts with ~/.bash",
		`split -l 1 big.txt "$P"`:                           `a split prefix the check cannot read, "$P"`,
		`split -l 1 --additional-suffix="$S" big.txt out/x`: `a split suffix the check cannot read`,
		`split -l $P big.txt out/x`:                         `a split prefix the check cannot read, $P`,
	} {
		params, _ := json.Marshal(map[string]string{"command": cmd})
		env := &domain.ActionEnvelope{ToolName: "Bash", ToolGroup: "shell", Parameters: params}
		if _, reason := ViolatesProtectedPaths(env, prefixes); !strings.Contains(reason, want) {
			t.Errorf("%q: reason %q, want it to contain %q", cmd, reason, want)
		}
	}
}
