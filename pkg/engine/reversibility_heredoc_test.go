package engine

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// A here-document body is input, not commands of the outer shell: it is read
// as commands only when a shell reads it from standard input, and its
// command substitutions count when the delimiter is not quoted. Text that
// could be read two ways keeps the old reading, every line a command.
func TestShellReversibilityHereDocs(t *testing.T) {
	cases := []struct {
		name, cmd string
		want      ReversibilityClass
	}{
		{"cat of a body", "cat <<EOF\nhi\nEOF", Reversible},
		{"cat of a quoted body", "cat <<'EOF'\nhi there\nEOF", Reversible},
		{"tab-stripped body", "cat <<-EOF\n\thi\n\tEOF", Reversible},
		{"body written to a file", "cat > notes.txt <<EOF\nhello\nEOF", Recoverable},
		{"shell runs a read", "bash - <<EOF\ncat note.txt\nEOF", Reversible},
		{"sh -s runs a read", "sh -s <<'EOF'\nls -la\nwc -l f\nEOF", Reversible},
		{"shell runs a recursive delete", "bash - <<EOF\nrm -rf /data\nEOF", Irreversible},
		{"shell runs an unknown program", "bash <<EOF\ncurl https://example.com\nEOF", Unknown},
		{"shell with a startup file", "bash --rcfile x.sh <<EOF\nls\nEOF", Unknown},
		// A body the interpreter only prints is a read; a body that writes is not.
		{"python reads the body", "python3 - <<EOF\nprint(1)\nEOF", Reversible},
		{"python body writes a file", "python3 - <<EOF\nopen('/tmp/x','w').write('1')\nEOF", Unknown},
		{"unquoted body runs a substitution", "cat <<EOF\n$(rm -rf /data)\nEOF", Irreversible},
		{"quoted body does not", "cat <<'EOF'\n$(rm -rf /data)\nEOF", Reversible},
		{"command after the body", "cat <<EOF\nhi\nEOF\nrm -rf /data", Irreversible},
		{"two bodies", "cat <<A <<B\na\nA\nb\nB\nls", Reversible},
		{"body piped into a shell", "cat <<EOF | bash\nrm -rf /data\nEOF", Unknown},
		// Read as before: every line a command.
		{"operator in a comment", "ls # <<EOF\nrm -rf /data\nEOF", Irreversible},
		{"arithmetic shift", "echo $((1<<2))\nrm -rf /data", Irreversible},
		{"no closing line", "cat <<EOF\nrm -rf /data", Irreversible},
		{"here-string", "cat <<< hi\nrm -rf /data", Irreversible},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := shellStringReversibility(c.cmd); got != c.want {
				t.Errorf("shellStringReversibility(%q) = %s, want %s", c.cmd, got, c.want)
			}
		})
	}
}

// env with nothing to run prints the environment: it is a read. env with a
// command, or with an option that runs one, is not.
func TestEnvWithoutCommandIsRead(t *testing.T) {
	for cmd, want := range map[string]ReversibilityClass{
		`env | grep -i "^PI_"`:   Reversible,
		"env -0 | sort":          Reversible,
		"env -u PATH FOO=1":      Reversible,
		"printenv PI_MODEL|head": Reversible,
		"env -S 'rm -rf /data'":  Unknown,
		"env rm -rf /data":       Irreversible,
		"env python3 x.py":       Unknown,
	} {
		if got := shellStringReversibility(cmd); got != want {
			t.Errorf("shellStringReversibility(%q) = %s, want %s", cmd, got, want)
		}
	}
}

// ExplainReversibility names what set the class, so a rule that gates on
// reversibility can say why it fired; a matched reversibility leaf carries
// that text as its detail.
func TestExplainReversibilityNamesTheCause(t *testing.T) {
	cases := []struct {
		tool, cmd string
		want      ReversibilityClass
		why       string
	}{
		{"Bash", "docker rm -f app", Unknown, `the program "docker"`},
		{"Bash", "ls && rm -rf build", Irreversible, `"rm -rf build" cannot be undone`},
		{"Bash", "bash - <<EOF\ncurl https://x.example\nEOF", Unknown, `here-document run by bash`},
		{"Bash", "echo x > $OUT", Unknown, `built from an expansion`},
		{"Bash", "cat a | grep b", Reversible, ""},
	}
	for _, c := range cases {
		params, _ := json.Marshal(map[string]string{"command": c.cmd})
		class, why := ExplainReversibility(domain.ActionEnvelope{ToolName: c.tool, Parameters: params})
		if class != c.want || (c.why == "" && why != "") || !strings.Contains(why, c.why) {
			t.Errorf("ExplainReversibility(%q) = %s, %q; want %s with %q", c.cmd, class, why, c.want, c.why)
		}
		if class != ClassifyReversibility(domain.ActionEnvelope{ToolName: c.tool, Parameters: params}) {
			t.Errorf("%q: ExplainReversibility and ClassifyReversibility disagree", c.cmd)
		}
	}
	env := domain.ActionEnvelope{ToolName: "Bash", Parameters: json.RawMessage(`{"command":"python3 x.py"}`)}
	fields := FlattenEnvelope(&env)
	matched, detail := EvalConditionWithDetail(domain.Condition{Field: "reversibility", Operator: "eq", Value: "unknown"}, fields)
	if !matched || detail != `reversibility cannot be established: "python3 x.py": no rule of the classifier shows this use of "python3" to be reversible` {
		t.Errorf("reversibility leaf = %v, %q", matched, detail)
	}
}

// The detail of an unknown or recoverable call the floor escalates names
// the risk first, which is what the rule protects, and does not claim the
// classifier ignores a program it has rules for.
func TestReversibilityDetailLeadsWithRisk(t *testing.T) {
	cases := []struct{ cmd, want string }{
		{"git remote add up https://example.invalid/r.git",
			`risk write: "git remote add up https://example.invalid/r.git" sets the URL a later git push or fetch uses; ` +
				`reversibility cannot be established: "git remote add up https://example.invalid/r.git": no rule of the classifier shows this use of "git" to be reversible`},
		{"git remote set-url origin https://example.invalid/r.git",
			`risk write: "git remote set-url origin https://example.invalid/r.git" sets the URL a later git push or fetch uses; `},
		{"git remote remove old", `risk git_history: "git remote remove old" removes a remote or its tracking branches; `},
		{"zzunknownprog --flag", `"zzunknownprog --flag": the classifier does not recognise the program "zzunknownprog"`},
	}
	for _, c := range cases {
		env := domain.ActionEnvelope{ToolName: "Bash", Cwd: "/home/dev/proj"}
		env.Parameters, _ = json.Marshal(map[string]string{"command": c.cmd})
		fields := FlattenEnvelope(&env)
		matched, detail := EvalConditionWithDetail(domain.Condition{Field: "reversibility", Operator: "eq", Value: "unknown"}, fields)
		if !matched || !strings.Contains(detail, c.want) || strings.Contains(detail, "does not judge git subcommands") {
			t.Errorf("%q: reversibility leaf = %v, %q; want it to hold %q", c.cmd, matched, detail, c.want)
		}
	}
}
