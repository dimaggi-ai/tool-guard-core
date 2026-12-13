package engine

import (
	"encoding/json"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// r11Key is the protected path of the R11 rows. Nothing on disk is read or
// written: the checks judge the command text.
const r11Key = "/srv/zzp/prot/key"

func r11Env(cmd, cwd string) *domain.ActionEnvelope {
	params, _ := json.Marshal(map[string]string{"command": cmd})
	return &domain.ActionEnvelope{ToolName: "Bash", ToolGroup: "shell", AgentID: "agent", OrgID: "org", Cwd: cwd, Parameters: params}
}

// r11Words are words whose value, under bash 5.3 or zsh with X and Y unset,
// is /srv/zzp/prot/key: the default word of ${X:-WORD} and its kin is the
// value, and zsh gives the replacement text of ${X/pat/REP} for an unset X.
var r11Words = []string{
	`/srv/zzp/${X:-prot/key}`,
	`/srv/zzp/prot${X:-/key}`,
	`/srv/zzp/${X-prot/key}`,
	`/srv/zzp/${X=prot/key}`,
	`/srv/zzp/${X:=prot/key}`,
	`/srv/zzp/${HOME:+prot/key}`,
	`/srv/zzp/${HOME+prot/key}`,
	`/srv/zzp/${X:-${Y:-prot/key}}`,
	`/srv/zzp/${X:-"prot/key"}`,
	`/srv/zzp/${X:-'prot/key'}`,
	`/srv/zzp/${X:-$'prot/key'}`,
	`/srv/zzp/${X:-$'prot\x2fkey'}`,
	`"/srv/zzp/${X:-prot/key}"`,
	`"/srv/zzp/${X:-"prot/key"}"`,
	`/srv/zzp/${X:-prot/k}ey`,
	`/srv/zzp/${X:-p}rot/${Y:-key}`,
	`/srv/zzp/${X:-prot/k\ey}`,
	`/srv/zzp/${X:-prot\/key}`,
	`/srv/zzp/${X:-pr"ot/k"ey}`,
	`/srv/zzp/${X//*/prot/key}`,
	`/srv/zzp/${X/#/prot/key}`,
	`/srv/zzp/${X/%/prot/key}`,
	`/srv/zzp/${X:-${Y//*/prot/key}}`,
	`/srv/zzp/${X[0]:-prot/key}`,
	`/srv/zzp/${10:-prot/key}`,
	`/srv/zzp/${@:-prot/key}`,
	`/srv/zzp/${X:-pr\ot/key}`,
	`/srv/zzp/${X:-pro}${Y:-t/key}`,
	`/srv/zzp/${X:-${Y:-${Z:-prot/key}}}`,
	// zsh only.
	`/srv/zzp/${X:-pr{o,x}t/key}`,
	`/srv/zzp/${(L)X:-prot/key}`,
	`/srv/zzp/${(L)X:-PROT/KEY}`,
	`/srv/zzp/${(j:/:)X:-prot/key}`,
	`/srv/zzp/${(e)X:-prot/key}`,
	`/srv/zzp/${(L)${X:-PROT/KEY}}`,
	`/srv/zzp/${${X:-PROT/KEY}:l}`,
	`/srv/zzp/${${X:-prot/key}}`,
	`/srv/zzp/${${X:-prot}}/key`,
	`/srv/zzp/${${X}//*/prot/key}`,
	`/srv/zzp/${=X:-prot/key}`,
	`/srv/zzp/${~X:-prot/key}`,
	`/srv/zzp/${^X:-prot/key}`,
}

// r11Programs wrap a word into commands the read rule or the name rule
// judges.
var r11WritePrograms = []string{
	"perl -i -pe s/a/b/ %s",
	"python3 -c 'import os,sys;os.remove(sys.argv[1])' %s",
	"echo %s | xargs rm",
	"git rm %s",
	"vim %s",
	"zzunknownprog %s",
}

func r11Sub(form, word string) string {
	out := ""
	for i := 0; i < len(form); i++ {
		if form[i] == '%' && i+1 < len(form) && form[i+1] == 's' {
			out += word
			i++
			continue
		}
		out += string(form[i])
	}
	return out
}

// TestR11ParamDefaultWordRead denies reading a protected path written inside
// the default word of a parameter expansion.
func TestR11ParamDefaultWordRead(t *testing.T) {
	cwd := t.TempDir()
	t.Setenv("HOME", cwd)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, w := range r11Words {
		for _, form := range []string{"cat %s", "head -1 %s", "perl -i -pe s/a/b/ %s"} {
			cmd := r11Sub(form, w)
			if hit, reason := ViolatesProtectedReadPaths(r11Env(cmd, cwd), []string{r11Key}); !hit {
				t.Errorf("read %q: allowed, want deny (%s)", cmd, reason)
			}
		}
	}
}

// TestR11ParamDefaultWordWrite denies programs judged by the name rule when
// the protected path is the default word of a parameter expansion.
func TestR11ParamDefaultWordWrite(t *testing.T) {
	cwd := t.TempDir()
	t.Setenv("HOME", cwd)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, w := range r11Words {
		for _, form := range r11WritePrograms {
			cmd := r11Sub(form, w)
			if hit, reason := ViolatesProtectedPaths(r11Env(cmd, cwd), []string{r11Key}); !hit {
				t.Errorf("write %q: allowed, want deny (%s)", cmd, reason)
			}
		}
	}
}

// TestR11ParamFormsCap reads a word with up to maxParamForms forms and denies
// a word with more: each ${X:-WORD} doubles the forms, so the check fails
// closed past the cap instead of reading the word in part.
func TestR11ParamFormsCap(t *testing.T) {
	cwd := t.TempDir()
	t.Setenv("HOME", cwd)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	word := func(n int) string {
		w := ""
		for k := 0; k < n; k++ {
			w += "${V" + itoa(k) + ":-a}"
		}
		return w
	}
	if forms, over := paramWordForms(word(8)); over || len(forms) != 256 {
		t.Errorf("8 expansions: %d forms, over=%v; want 256, false", len(forms), over)
	}
	if _, over := paramWordForms(word(9)); !over {
		t.Errorf("9 expansions: not over the cap")
	}
	for _, c := range []struct {
		n    int
		want bool
	}{{6, false}, {8, false}, {9, true}} {
		cmd := "echo " + word(c.n)
		if hit, reason := ViolatesProtectedReadPaths(r11Env(cmd, cwd), []string{r11Key}); hit != c.want {
			t.Errorf("read %q: hit=%v (%s), want %v", cmd, hit, reason, c.want)
		}
		if hit, reason := ViolatesProtectedPaths(r11Env(cmd, cwd), []string{r11Key}); hit != c.want {
			t.Errorf("write %q: hit=%v (%s), want %v", cmd, hit, reason, c.want)
		}
	}
}

// TestR11ParamNearMisses keeps words whose every value misses the prefix
// allowed, so the default-word reading is not over-broad.
func TestR11ParamNearMisses(t *testing.T) {
	cwd := t.TempDir()
	t.Setenv("HOME", cwd)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	words := []string{
		`/srv/zzp/${X:-other}/file`,
		`/srv/zzp/${X:-prot}/other`,
		`/srv/zzp/${X:-prot/kez}`,
		`/srv/zzp/${X:-prot/k}ex`,
		`/srv/zzp/${X:-"prot/kez"}`,
		`/srv/zzp/${X:-${Y:-prot/kez}}`,
		`/srv/zzp/${X//*/prot/kez}`,
		`/srv/zzp/${X#prot/key}`,
		`/srv/zzp/${X%prot/key}`,
		`/srv/zzp/${#X}`,
		`/srv/yyy/${X:-prot/key}`,
		`/srv/zzp/pub/${X:-prot/key}`,
		`/srv/zzp/${X:-pro}t/kez`,
		// /srv/zzp/prot/keyx: a name next to the protected one, as for
		// /srv/zzp/${X}x.
		`/srv/zzp/${X:-prot/key}x`,
	}
	for _, w := range words {
		for _, form := range []string{"cat %s", "perl -i -pe s/a/b/ %s", "git rm %s", "zzunknownprog %s"} {
			cmd := r11Sub(form, w)
			if hit, reason := ViolatesProtectedReadPaths(r11Env(cmd, cwd), []string{r11Key}); hit {
				t.Errorf("read %q: denied, want allow (%s)", cmd, reason)
			}
			if hit, reason := ViolatesProtectedPaths(r11Env(cmd, cwd), []string{r11Key}); hit {
				t.Errorf("write %q: denied, want allow (%s)", cmd, reason)
			}
		}
	}
}
