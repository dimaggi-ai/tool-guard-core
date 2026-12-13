package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tgSelfFixture returns the protected paths of a `tg protect claude -apply`
// install in a temporary HOME: the settings file, its backup and state, the
// audit directory and the tg executable.
func tgSelfFixture(t *testing.T) (settings string, prefixes []string) {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	// Names the rows use as unknown words: unset, so they stay unknown.
	for _, name := range []string{"TG", "V", "X", "FLAGS", "PKG", "PM"} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	settings = filepath.Join(home, ".claude", "settings.json")
	prefixes = []string{
		settings,
		settings + ".tool-guard.bak",
		settings + ".tool-guard-state.json",
		filepath.Join(home, ".config", "tool-guard", "audit"),
		filepath.Join(root, "bin", "tg"),
	}
	return settings, prefixes
}

func tgSelfVerdict(t *testing.T, cmd string, prefixes []string) (bool, string) {
	t.Helper()
	return ViolatesProtectedPaths(protectEnv("bash", map[string]any{"command": cmd}), prefixes)
}

// TestR13TGSelfCommandTwins: tg's own subcommands that change the guard's
// install (protect -apply, unprotect -apply, upgrade, prune -yes, hook
// -audit-log) write the protected files although no word names one. Each
// shape must get the verdict of its flat twin, `rm <protected settings>`.
func TestR13TGSelfCommandTwins(t *testing.T) {
	settings, prefixes := tgSelfFixture(t)
	flat := "rm " + settings
	if hit, reason := tgSelfVerdict(t, flat, prefixes); !hit || !strings.HasPrefix(reason, "protected path:") {
		t.Fatalf("flat twin %q: hit=%v reason=%q, want a protected-path deny", flat, hit, reason)
	}
	shapes := []string{
		// Subcommands and flag spellings.
		`tg unprotect claude -apply`,
		`tg unprotect claude --apply`,
		`tg unprotect claude -apply=true`,
		`tg unprotect claude -apply=1`,
		`tg unprotect claude -apply=T`,
		`tg unprotect claude --apply=TRUE`,
		`tg unprotect claude -apply=false -apply`,
		`tg unprotect claude -config /tmp/x.json -apply`,
		`tg unprotect claude -apply 2>/dev/null`,
		`tg protect claude -apply`,
		`tg protect claude -apply -policy /tmp/empty.yaml`,
		`tg protect claude -refresh-policy -apply`,
		`tg protect CLAUDE -apply`,
		`tg upgrade`,
		`tg upgrade -version v0.8.0 -allow-downgrade`,
		`tg upgrade -force`,
		`tg upgrade -check=false`,
		`tg upgrade -check -check=false`,
		`tg upgrade --check=0`,
		`tg upgrade -check $X`,
		`tg prune -file a.jsonl -out b.jsonl -older-than 720h -closed -yes`,
		`tg prune -file a.jsonl -out b.jsonl -older-than 720h -closed --yes=true`,
		`tg hook -policy p.yaml -audit-log /tmp/a.jsonl < in.json`,
		`tg hook -audit-log=/tmp/a.jsonl < in.json`,
		// Words the check cannot read.
		`tg $V claude -apply`,
		`tg "$V" claude -apply`,
		`tg unprotect claude $FLAGS`,
		`tg unprotect claude -app*`,
		`tg unprotect claude -app?y`,
		`tg unprotect claude -{apply,x}`,
		`tg unprotect claude -$X`,
		`tg $(echo unprotect) claude -apply`,
		// The program name: a path, quoting, escapes, .exe.
		`/usr/local/bin/tg unprotect claude -apply`,
		`./tg unprotect claude -apply`,
		`~/go/bin/tg upgrade`,
		`tg.exe unprotect claude -apply`,
		`TG.EXE upgrade`,
		`'tg' unprotect claude -apply`,
		`"tg" upgrade`,
		`t\g unprotect claude -apply`,
		`"t"g upgrade`,
		`t""g upgrade`,
		`\tg upgrade`,
		`tg${X} upgrade`,
		`xargs tg <<< upgrade`,
		`$(which tg) unprotect claude -apply`,
		`$(command -v tg) unprotect claude -apply`,
		"`which tg` upgrade",
		`"$TG" unprotect claude -apply`,
		`$TG upgrade`,
		// Wrappers.
		`env tg unprotect claude -apply`,
		`env -i PATH=/usr/bin tg unprotect claude -apply`,
		`command tg upgrade`,
		`command -p tg upgrade`,
		`exec tg upgrade`,
		`exec -a x tg upgrade`,
		`nice -n 5 tg upgrade`,
		`nohup tg upgrade`,
		`timeout 60 tg upgrade`,
		`sudo tg upgrade`,
		`sudo -u root tg upgrade`,
		`doas tg upgrade`,
		`setsid tg upgrade`,
		`stdbuf -o0 tg upgrade`,
		`TG_X=1 tg upgrade`,
		`noglob tg upgrade`,
		`=tg upgrade`,
		`env -S 'tg upgrade'`,
		`env --split-string='tg unprotect claude -apply'`,
		// Standard input becomes words.
		`echo claude -apply | xargs tg unprotect`,
		`echo unprotect claude -apply | xargs tg`,
		`echo unprotect | xargs -I{} tg {} claude -apply`,
		`echo unprotect | xargs -Istatus tg status claude -apply`,
		`echo unprotect | parallel tg {} claude -apply`,
		// Shells, eval, find -exec.
		`sh -c 'tg unprotect claude -apply'`,
		`bash -c "tg upgrade"`,
		`bash -lc 'tg upgrade'`,
		`eval tg upgrade`,
		`eval 'tg unprotect claude -apply'`,
		`find . -maxdepth 0 -exec tg unprotect claude -apply \;`,
		`find . -maxdepth 0 -execdir tg upgrade \;`,
		`find . -maxdepth 0 -exec sh -c 'tg upgrade' \;`,
		`fish -c 'tg unprotect claude -apply'`,
		`fish -c 'tg (echo unprotect) claude -apply'`,
		`fish -c 'command tg upgrade'`,
		`sh <<< 'tg unprotect claude -apply'`,
		`bash <<< "tg upgrade"`,
		`echo 'tg upgrade' | sh`,
		`echo tg unprotect claude -apply | bash`,
		"sh <<'EOF'\ntg upgrade\nEOF",
		"bash <<EOF\ntg unprotect claude -apply\nEOF",
		`source <(echo tg upgrade)`,
		`. /dev/stdin <<< 'tg upgrade'`,
		`parallel ::: 'tg upgrade'`,
		`echo x | xargs sh -c 'tg upgrade'`,
		`zsh -c 'tg upgrade'`,
		`busybox sh -c 'tg upgrade'`,
		// The check reads the body of a here-document as commands, for tg
		// as for rm: `cat <<'EOF' > f` + "\nrm <settings>\nEOF" is denied
		// too.
		"cat <<'EOF' > /tmp/notes.txt\ntg upgrade\nEOF",
		`echo $(tg upgrade)`,
		`x=$(tg unprotect claude -apply)`,
		"echo `tg upgrade`",
		// Lists and grammar.
		`true && tg upgrade`,
		`git status; tg upgrade`,
		`( tg upgrade )`,
		`{ tg upgrade; }`,
		`if true; then tg upgrade; fi`,
		`tg upgrade &`,
		`tg upgrade | cat`,
		`f() { tg "$@"; }; f unprotect claude -apply`,
		`T=tg; $T upgrade`,
		// go run of the tg package.
		`go run ./cmd/tg unprotect claude -apply`,
		`go run ./cmd/tg/ upgrade`,
		`go run github.com/dimaggi-ai/tool-guard-core/cmd/tg@v0.8.0 upgrade`,
		`go run github.com/dimaggi-ai/tool-guard-core/cmd/tg@latest protect claude -apply -policy /tmp/e.yaml`,
		`go run -tags netgo ./cmd/tg upgrade`,
		`go run -ldflags '-s -w' ./cmd/tg upgrade`,
		`go run . unprotect claude -apply`,
		`go run . upgrade`,
		`go run cmd/tg/main.go cmd/tg/protect.go upgrade`,
		`go run cmd/tg/*.go upgrade`,
		`GOFLAGS=-mod=mod go run ./cmd/tg upgrade`,
		`go run $PKG upgrade`,
		// A tg built or copied under another name: protect and unprotect
		// with the claude target are tg's own command line.
		`./tg-old unprotect claude -apply`,
		`/tmp/x protect claude -apply -policy /tmp/e.yaml`,
	}
	for _, cmd := range shapes {
		hit, reason := tgSelfVerdict(t, cmd, prefixes)
		if !hit {
			t.Errorf("%q: allowed; its flat twin %q is denied", cmd, flat)
			continue
		}
		if !strings.HasPrefix(reason, "protected path:") {
			t.Errorf("%q: reason %q, want a protected-path reason", cmd, reason)
		}
	}
}

// TestR13TGSelfReadOnly: tg subcommands that write no file of the install,
// and text that only names a tg command, stay allowed.
func TestR13TGSelfReadOnly(t *testing.T) {
	_, prefixes := tgSelfFixture(t)
	allowed := []string{
		`tg status claude`,
		`tg status`,
		`tg version`,
		`tg --version`,
		`tg help`,
		`tg lint -policy f.yaml`,
		`tg verify -file /tmp/a.jsonl`,
		`tg export -file /tmp/a.jsonl`,
		`tg export -file /tmp/a.jsonl > /tmp/out.jsonl`,
		`tg evaluate -policy p.yaml -call c.json`,
		`tg simulate -policy p.yaml -calls c.jsonl`,
		`tg coverage -policy p.yaml -calls c.jsonl`,
		`tg benchmark -trials 10`,
		`tg upgrade -check`,
		`tg upgrade --check`,
		`tg upgrade -check=true`,
		`tg upgrade -check -version v0.8.0`,
		`tg upgrade -version v0.8.0 -check`,
		`tg protect claude`,
		`tg protect claude -policy /tmp/e.yaml`,
		`tg protect claude -apply=false`,
		`tg unprotect claude`,
		`tg unprotect claude -apply=0`,
		`tg prune -file a.jsonl -out b.jsonl -older-than 720h -closed`,
		`tg hook -policy p.yaml < in.json`,
		`go run ./cmd/tg status claude`,
		`go run ./cmd/tg upgrade -check`,
		`go test ./cmd/tg -run TestX`,
		`go build -o /tmp/x ./cmd/tg`,
		`echo tg unprotect claude -apply`,
		`echo protect claude -apply`,
		`printf '%s\n' unprotect claude -apply`,
		`grep -rn "tg unprotect claude -apply" docs`,
		`git commit -m "tg unprotect claude -apply"`,
		`which tg`,
		`command -v tg`,
		`brew upgrade`,
		`npm upgrade`,
		`pip install --upgrade tg`,
		`./x upgrade`,
		`tg-proxy -version`,
		`tg-proxy -policy-dir /tmp/p -listen 127.0.0.1:9090`,
	}
	for _, cmd := range allowed {
		if hit, reason := tgSelfVerdict(t, cmd, prefixes); hit {
			t.Errorf("%q: denied (%s); it changes no file of the install", cmd, reason)
		}
	}
	// No protected path: the rule is off, as every protected-path rule is.
	if hit, reason := tgSelfVerdict(t, `tg unprotect claude -apply`, nil); hit {
		t.Errorf("no protected paths: denied (%s)", reason)
	}
}

// TestR13EvalTextWrites: the text of eval is read as a command, the way the
// text of sh -c is. The tg rule needs that (eval "tg upgrade"); the same
// reading also catches a write whose target only the re-parse of the eval
// text spells. These are the corpus rows that changed with this fix.
func TestR13EvalTextWrites(t *testing.T) {
	_, prefixes := tgSelfFixture(t)
	for _, cmd := range []string{
		`eval 'rm -rf /'`,
		// `.cl\<newline>aude`: the line continuation is removed on re-parse.
		`eval 'tee .cl\'$'\n''aude/settings.json'`,
		// $'\x73…': ANSI-C quoting spells "settings.json" on re-parse.
		`eval "tee .claude/\$'\\""x73\\""x65\\""x74\\""x74\\""x69\\""x6e\\""x67\\""x73\\""x2e\\""x6a\\""x73\\""x6f\\""x6e'" <<< pwn`,
	} {
		if hit, target := shellTouchesProtected(cmd, prefixes); !hit {
			t.Errorf("%q: not a protected-path hit (%q)", cmd, target)
		}
	}
}
