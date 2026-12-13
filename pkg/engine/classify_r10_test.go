package engine

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// Round 10: an apostrophe in a comment or in the body of an expanding
// here-document is a plain character. bash runs the substitution after it
// (checked with bash 5.3), so the classifier must read it too.
func TestClassifyRound10HereDocQuotes(t *testing.T) {
	explain := func(cmd string) (ReversibilityClass, string) {
		params, _ := json.Marshal(map[string]string{"command": cmd})
		return ExplainReversibility(domain.ActionEnvelope{ToolName: "Bash", Parameters: params})
	}
	for _, cmd := range []string{
		"cat <<EOF\nit's $(rm -rf x)\nEOF",
		"cat <<-EOF\n\tit's $(rm -rf x)\n\tEOF",
		"cat <<EOF\nit's `rm -rf x`\nEOF",
		"true # don't\necho $(rm -rf x)",
		"echo $(cat <<EOF\nit's $(rm -rf x)\nEOF\n)",
		"echo \"$(true # it's )\nrm -rf x)\"",
		"cat <<EOF; echo ok\nit's $(rm -rf x)\nEOF",
	} {
		if class, why := explain(cmd); class == Reversible {
			t.Errorf("%q = reversible (%s)", cmd, why)
		}
	}
	for _, cmd := range []string{
		"cat <<'EOF'\nit's $(rm -rf x)\nEOF",
		"cat <<\\EOF\n$(rm -rf x)\nEOF",
		"true # $(rm -rf x)",
		"echo ${#PATH} # it's",
	} {
		if class, why := explain(cmd); class != Reversible {
			t.Errorf("%q = %s (%s), want reversible", cmd, class, why)
		}
	}
}

func TestExtractCommandSubstsHereDocsComments(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"cat <<EOF\nit's $(a)\nEOF\necho $(b)", []string{"a", "b"}},
		{"cat <<'EOF'\n$(a)\nEOF\necho $(b)", []string{"a", "b"}}, // a quoted body is read as shell text, as before
		{"cat <<EOF\nit's\nEOF\necho $(b)", []string{"b"}},
		{"true # it's $(a)\necho $(b)", []string{"b"}},
		{"echo a#b $(c)", []string{"c"}},
		{"echo $(( 1 << 2 )) $(c)", []string{"c"}},
		{"echo $(cat <<EOF\n)\nEOF\n) $(d)", []string{"cat <<EOF\n)\nEOF\n", "d"}},
		{"cat <<<'$(a)' $(b)", []string{"b"}},
		{"cat <<A <<B\n$(a)\nA\n$(b)\nB\n$(c)", []string{"a", "b", "c"}},
		{"cat <<EOF\n$(a)", []string{"a"}}, // no closing line: the body runs to the end
	}
	for _, c := range cases {
		if got := extractCommandSubsts(c.in); !slices.Equal(got, c.want) {
			t.Errorf("extractCommandSubsts(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := extractHereDocSubsts("it's \"$(a)\" # $(b)"); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("extractHereDocSubsts = %q", got)
	}
}

// Round 10 of the publish scan: a command substitution in a gh text prints
// file content through a command on the harmless list (verified with jq
// 1.8.2, GNU coreutils and git), or through a nested substitution.
func TestPubR10SubstitutionReaders(t *testing.T) {
	cases := []struct {
		body   string
		files  []string
		unread bool
	}{
		// The output is not known: GitHub would show it.
		{`$(jq -n env)`, nil, true},
		{`$(jq -rn '$ENV.GITHUB_TOKEN')`, nil, true},
		{`$(jq -rn '"\(env.T)"')`, nil, true},
		{`$(jq -nf s.json)`, nil, true},
		{`$(jq -c . s.json)`, nil, true},
		{`$(jq -n input s.json)`, nil, true},
		{`$(jq -n -L d 'import "s" as $s; $s')`, nil, true},
		{`$(jq -n 'include "m"; x')`, nil, true},
		{`$(jq "$F")`, nil, true},
		{`$(printf 's.txt\0' | sort --files0-from=-)`, nil, true},
		{`$(echo x | sort -o out)`, nil, true},
		{`$(wc --files0-from=list)`, nil, true},
		{`$(date -f s.txt 2>&1)`, nil, true},
		{`$(date --file=s.txt)`, nil, true},
		{`$(date 0101000025)`, nil, true},
		{`$(hostname -F s.txt)`, nil, true},
		{`$(jq . < "$F")`, nil, true},
		{`$(git config --get http.https://github.com/.extraheader)`, nil, true},
		{`$(git config --get --file x pypi.password)`, nil, true},
		{`$(git config --get credential.helper)`, nil, true},
		{`$(git rev-list --format=%B -1 HEAD)`, nil, true},
		{`$(git rev-list --header -1 HEAD)`, nil, true},
		{`$(git shortlog HEAD)`, nil, true},
		{`$(git log --all --format=%B)`, nil, true},
		{`$(git log --all --format='%h %s')`, nil, true},
		{`$(git log --all)`, nil, true},
		{`$(git log --all --oneline)`, nil, true},
		// The file is scanned.
		{`$(jq . < s.json)`, []string{"s.json"}, false},
		{`$(head -c 99 < s.txt)`, []string{"s.txt"}, false},
		{`$(cat <<< "$(cat s.txt)")`, []string{"s.txt"}, false},
		{`$(tr a b <<< "$(cat s.txt)")`, []string{"s.txt"}, false},
		{`$(basename "$(cat s.txt)")`, []string{"s.txt"}, false},
		{"$(cat <<EOF\nit's $(cat s.txt)\nEOF\n)", []string{"s.txt"}, false},
		// Harmless.
		{"$(cat <<'EOF'\n$(cat s.txt)\nEOF\n)", nil, false},
		{`$(date +%F) $(date -u +%Y) $(date -Iseconds) $(hostname -s) $(uname -a) $(whoami)`, nil, false},
		{`$(echo x | sort -u | head -n 3) $(echo x | wc -l) $(echo a | cut -d, -f1)`, nil, false},
		{`$(jq -n --arg a b '$a') $(echo '{}' | jq -r '.env') $(jq -r .x <<< '{}')`, nil, false},
		{`$(git config --get user.email) $(git rev-list --count HEAD) $(git shortlog -sn HEAD)`, nil, false},
		{`$(git log --all --format=%H) $(git log --format='%h %an %ad %d')`, nil, false},
		{`$(basename "$PWD") $(seq -w 1 3) $(id -un)`, nil, false},
	}
	for _, c := range cases {
		cmd := `gh pr create -t t --body "` + c.body + `"`
		steps := ReadPublishCommand(cmd).Steps
		if len(steps) != 1 {
			t.Errorf("%q: %d steps, want 1", cmd, len(steps))
			continue
		}
		st := steps[0]
		if !equalStrings(st.Files, c.files) || (len(st.Unread) > 0) != c.unread {
			t.Errorf("%q: files %q unread %q, want files %q unread %v", cmd, st.Files, st.Unread, c.files, c.unread)
		}
	}
	// A here-document read as standard input: its substitutions run.
	for _, cmd := range []string{
		"gh gist create - <<EOF\nit's $(cat s.txt)\nEOF",
		"gh pr create -t t --body-file - <<EOF\n$(cat s.txt)\nEOF",
	} {
		steps := ReadPublishCommand(cmd).Steps
		if len(steps) != 1 || !equalStrings(steps[0].Files, []string{"s.txt"}) {
			t.Errorf("%q: %+v, want the file s.txt", cmd, steps)
		}
	}
}

func TestPubGitFormatSafe(t *testing.T) {
	for f, want := range map[string]bool{
		"%H":                      true,
		"%h %an <%ae> %ad %cr %d": true,
		"%C(auto)%h%Creset %<(10)%an %x09 %(describe) %G?": true,
		"%s":          false,
		"%h %b":       false,
		"%B":          false,
		"%N":          false,
		"%gs":         false,
		"%(trailers)": false,
		"%f":          false,
		"%":           false,
		"plain text":  true,
	} {
		if got := pubGitFormatSafe(f); got != want {
			t.Errorf("pubGitFormatSafe(%q) = %v, want %v", f, got, want)
		}
	}
}
