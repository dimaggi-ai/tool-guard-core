package engine

import (
	"encoding/json"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// TestFloorSkips (R7): only a Bash command of programs that write no file,
// with no redirection, expansion, substitution or group, skips the frozen
// floor. The deny rows are the shapes the R7 review named as
// ways to hide a write behind a skipped floor.
func TestFloorSkips(t *testing.T) {
	cases := []struct {
		tool   string
		params map[string]interface{}
		want   bool
	}{
		{"Bash", map[string]interface{}{"command": "echo '*/*'"}, true},
		{"Bash", map[string]interface{}{"command": "ls -d */*", "description": "list", "cwd": "/home/u"}, true},
		{"Bash", map[string]interface{}{"command": `echo '["HOME", "SETTINGS"]'`}, true},
		{"Bash", map[string]interface{}{"command": "du -sh * | sort -hr | head -20"}, true},
		{"Bash", map[string]interface{}{"command": "ls -d */* | head -n 5; echo */* | wc -w"}, true},
		{"Bash", map[string]interface{}{"command": "ls * | sort -o x"}, false},
		{"Bash", map[string]interface{}{"command": "ls * | head ~/.netrc"}, false},
		{"Bash", map[string]interface{}{"command": "ls * | uniq a b"}, false},
		{"Bash", map[string]interface{}{"command": "ls * | tail --pid=1"}, false},
		{"Bash", map[string]interface{}{"command": "echo a # ; cp x ~/.claude/settings.json"}, false},
		{"Bash", map[string]interface{}{"command": "pwd && ls -la; echo done || true &"}, true},
		{"Bash", map[string]interface{}{"command": "printf '%s ' *", "timeout": 5000, "run_in_background": false}, true},
		{"Bash", map[string]interface{}{"command": "printf '%s\\n' *"}, false},
		{"bash", map[string]interface{}{"command": "stat -c %s x"}, true},

		{"Bash", map[string]interface{}{"command": "echo pwn > ~/.claude/settings.json"}, false},
		{"Bash", map[string]interface{}{"command": "echo hi >(tee ~/.claude/settings.json)"}, false},
		{"Bash", map[string]interface{}{"command": "printf -v PATH /tmp/evil; ls x"}, false},
		{"Bash", map[string]interface{}{"command": "printf -- -v x"}, true},
		{"Bash", map[string]interface{}{"command": "printf -vX y"}, false},
		{"Bash", map[string]interface{}{"command": "echo '*/*'; rm -rf ~/.claude/settings.json"}, false},
		{"Bash", map[string]interface{}{"command": "echo '*/*'; cp x .claude/settings.json"}, false},
		{"Bash", map[string]interface{}{"command": "echo $(cp x y)"}, false},
		{"Bash", map[string]interface{}{"command": "echo `cp x y`"}, false},
		{"Bash", map[string]interface{}{"command": "echo *(e:'cp x y':)"}, false},
		{"Bash", map[string]interface{}{"command": "ls +(c|d)"}, false},
		{"Bash", map[string]interface{}{"command": "{ ls; }"}, false},
		{"Bash", map[string]interface{}{"command": "FOO=x ls"}, false},
		{"Bash", map[string]interface{}{"command": "'ls' x"}, false},
		{"Bash", map[string]interface{}{"command": "/bin/ls x"}, false},
		{"Bash", map[string]interface{}{"command": "ls x\ncp a b"}, false},
		{"Bash", map[string]interface{}{"command": `ls x\;cp`}, false},
		{"Bash", map[string]interface{}{"command": "echo x | xargs cp y"}, false},
		{"Bash", map[string]interface{}{"command": "ls < f"}, false},
		{"Bash", map[string]interface{}{"command": "ls", "file_path": "/home/u/.claude/settings.json"}, false},
		{"Bash", map[string]interface{}{"command": ""}, false},
		{"Bash", map[string]interface{}{"command": 1}, false},
		{"Write", map[string]interface{}{"command": "ls"}, false},
		{"shell", map[string]interface{}{"command": "ls"}, false},
	}
	for _, c := range cases {
		raw, err := json.Marshal(c.params)
		if err != nil {
			t.Fatal(err)
		}
		env := &domain.ActionEnvelope{ToolName: c.tool, Parameters: raw}
		if got := floorSkips(env); got != c.want {
			t.Errorf("%s %v: floorSkips = %v, want %v", c.tool, c.params, got, c.want)
		}
	}
}
