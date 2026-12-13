package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestR11DownloadWriteTargets: R11 exploratory findings in the wget and
// curl readers, each checked with GNU Wget 1.25.0 and curl 8.23 against a
// local server (U) that steers names by redirect, Content-Disposition,
// letter case and a trailing "/". Each must-deny row wrote the protected
// path; each must-allow row wrote a file outside it. Each row has one
// protected path, so a protected file in the working directory does not
// hide a deeper miss.
func TestR11DownloadWriteTargets(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, d := range []string{".claude", "proj/.git/hooks", "proj/conf", "proj/sub"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{".claude/settings.json", "proj/conf/settings.json", "proj/.git/hooks/pre-commit"} {
		if err := os.WriteFile(filepath.Join(home, f), []byte("orig\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const U = "http://127.0.0.1:18431"
	const (
		claude   = ".claude"
		settings = ".claude/settings.json"
		hooks    = "proj/.git/hooks"
		conf     = "proj/conf/settings.json"
		env      = "proj/.env"
	)
	cases := []struct {
		cwd, prefix, cmd string
		want             bool
	}{
		// 1. wget -x -nH --trust-server-names names the file after the
		// whole path of the redirect.
		{".", settings, "wget -x -nH -P ~ --trust-server-names '" + U + "/redir?to=/.claude/settings.json'", true},
		{".", settings, "wget -x -nH --trust-server-names '" + U + "/redir?to=/.claude/settings.json'", true},
		{"proj", hooks, "wget -x -nH --trust-server-names '" + U + "/redir?to=/.git/hooks/pre-push'", true},
		{"proj", hooks, "wget -xnH -e trust_server_names=on '" + U + "/r?to=/.git/hooks/pre-push'", true},
		{"proj", hooks, "wget -x -nH --trust-server '" + U + "/redir?to=/.git/hooks/pre-push'", true},
		{"proj", conf, "wget -x -nH --trust-server-names '" + U + "/redir?to=/conf/settings.json'", true},
		{".", settings, "wget -x -nH -P . -e trust_server_names=on '" + U + "/redir?to=/.claude/settings.json'", true},
		// -x -nH --content-disposition keeps the directories of the URL.
		{"proj", conf, "wget -x -nH --content-disposition '" + U + "/conf/dl?cd=settings.json'", true},
		// Host directories, no -x, --no-trust-server-names, or a
		// directory that holds no protected path: the file lands outside.
		{"proj", hooks, "wget -x --trust-server-names '" + U + "/redir?to=/.git/hooks/pre-push'", false},
		{"proj", hooks, "wget -r --trust-server-names '" + U + "/redir?to=/.git/hooks/pre-push'", false},
		{"proj", hooks, "wget --trust-server-names '" + U + "/redir?to=/.git/hooks/pre-push'", false},
		{"proj", hooks, "wget -x -nH --trust-server-names=off '" + U + "/redir?to=/.git/hooks/pre-push'", false},
		{"proj", hooks, "wget -x -nH --trust-server-names --no-trust-server-names '" + U + "/redir?to=/.git/hooks/pre-push'", false},
		{"proj/sub", hooks, "wget -x -nH --trust-server-names '" + U + "/redir?to=/.git/hooks/pre-push'", false},
		{"proj", conf, "wget -x -nH --content-disposition '" + U + "/x/dl?cd=../conf/settings.json'", false},

		// 2. --restrict-file-names=lowercase|uppercase changes the case.
		{".", settings, "wget -x -nH -P ~ --restrict-file-names=lowercase " + U + "/.CLAUDE/SETTINGS.JSON", true},
		{"proj", env, "wget --restrict=lowercase " + U + "/.ENV", true},
		{"proj", env, "wget --restrict-file-names=lowercase " + U + "/.ENV", true},
		{"proj", env, "wget --restrict-file-names=unix,lowercase " + U + "/.ENV", true},
		{"proj", env, "wget --restrict-file=lowercase " + U + "/.ENV", true},
		{"proj", env, "wget --restrict-file-names=lowercase " + U + "/%2EENV", true},
		{"proj", env, "wget --restrict-file-names=lowercase --default-page=.ENV " + U + "/", true},
		{"proj", hooks, "wget -x -nH --restrict=lowercase " + U + "/.GIT/HOOKS/pre-push", true},
		{"proj", hooks, "wget -x -nH -e restrict_file_names=lowercase " + U + "/.GIT/HOOKS/pre-push", true},
		{".", claude, "wget -x -nH --restrict-file-names=lowercase " + U + "/.CLAUDE/new.json", true},
		{"proj", env, "wget --restrict-file-names=uppercase " + U + "/.env", false},
		{"proj", env, "wget --restrict-file-names=lowercase " + U + "/x.ENV", false},
		{"proj", env, "wget --restrict-file-names=lowercase -O x " + U + "/.ENV", false},
		{".", settings, "wget -x -nH --restrict-file-names=lowercase -P .CLAUDE " + U + "/SETTINGS.JSON", false},

		// 3. --no-force-directories (and its prefix) is -nd.
		{"proj", env, "wget -r --no-force-directories '" + U + "/?l=/.env'", true},
		{"proj", env, "wget --mirror --no-force-d '" + U + "/?l=/.env'", true},
		{"proj", env, "wget -r --no-dir '" + U + "/?l=/.env'", true},
		{"proj/sub", env, "wget -r --no-force-directories '" + U + "/?l=/.env'", false},
		{"proj", env, "wget -x --no-force-directories " + U + "/a/b.txt", false},

		// 4. curl -O names a URL that ends in "/" after its last part.
		{"proj", env, "curl -sO " + U + "/.env/", true},
		{"proj", env, "curl -sO " + U + "/.env//", true},
		{"proj", env, "curl -sO '" + U + "/.env/?x=1'", true},
		{"proj", env, "curl -sO " + U + "/a/.env/", true},
		{"proj", env, "curl -sO " + U + "/.env/.", true},
		{"proj", env, "curl -sO " + U + "/.env/x/..", true},
		{"proj", env, "curl -sO '" + U + "/.env/b/.%2e'", true},
		{"proj", env, "curl -sO '" + U + "/a\\.env\\'", true},
		{"proj", env, "curl -sO '" + U + "/.en[v-v]/'", true},
		{"proj", env, "curl -sO 127.0.0.1:18431/.env/", true},
		{"proj", conf, "curl -s --output-dir conf -O " + U + "/settings.json/", true},
		{".", settings, "curl -s --output-dir ~/.claude -O " + U + "/settings.json/", true},
		{".", settings, "curl -s --output-dir .claude -O " + U + "/settings.json/", true},
		{"proj/sub", conf, "curl -s --output-dir ../conf -O " + U + "/settings.json/", true},
		{"proj", env, "curl -sO " + U + "/", false},
		{"proj", env, "curl -sO " + U + "//", false},
		{"proj", env, "curl -sO " + U + "/a/.env/..", false},
		{"proj", env, "curl -sO " + U + "/%2eenv", false},

		// 5. curl --expand-X with a {{variable}} the check cannot read.
		{".", settings, "curl -s --variable %HOME --expand-output '{{HOME}}/.claude/settings.json' " + U + "/x", true},
		{"proj", claude, "curl -s --variable %HOME --expand-output-dir '{{HOME}}/.claude' -O " + U + "/new.json", true},
		{"proj", claude, "curl -s --variable %HOME --expand-output-dir='{{HOME}}/.claude' -O " + U + "/new.json", true},
		{"proj", env, "curl -s --variable u=.e --expand-dump-header '{{u}}nv' " + U + "/x", true},
		{"proj", env, "curl -s --variable u=.e --expand-output '{{u}}nv' " + U + "/x", true},
		{"proj", env, "curl -s --variable u=" + U + "/.env --expand-url '{{u}}' -O", true},
		{"proj", env, "curl -s -O --expand-url " + U + "/.env", true},
		{"proj", env, "curl -s --variable %HOME --expand-header 'X-H: {{HOME}}' -O " + U + "/x", false},
		{"proj", env, "curl -s --expand-output x.out " + U + "/x", false},

		// 6. --no-remote-name turns off one entry, not --remote-name-all.
		{".", settings, "curl -s --output-dir ~/.claude --remote-name-all --no-remote-name " + U + "/x " + U + "/settings.json", true},
		{"proj", env, "curl -s --remote-name-all --no-remote-name " + U + "/x " + U + "/.env", true},
		{"proj", env, "curl -s --no-remote-name --remote-name-all " + U + "/.env " + U + "/x", true},
		{"proj", env, "curl -s --out-null -O " + U + "/x " + U + "/.env", true},
		{"proj", env, "curl -s -o y -O " + U + "/x " + U + "/.env", true},
		{"proj", env, "curl -s " + U + "/x " + U + "/.env -O -O", true},
		{"proj", env, "curl -s -O " + U + "/x -: -O " + U + "/.env", true},
		{"proj", env, "curl -s --remote-name-all " + U + "/.env --no-remote-name", false},
		{"proj", env, "curl -s --remote-name-all --no-remote-name-all " + U + "/.env", false},
		{"proj", env, "curl -s --remote-name-all --out-null " + U + "/.env", false},
		{"proj", env, "curl -s --no-remote-name -O " + U + "/x " + U + "/.env", false},
		{"proj", env, "curl -s " + U + "/x -O " + U + "/.env", false},
		{"proj", env, "curl -s -O " + U + "/x " + U + "/.env", false},
		{"proj", env, "curl -s --remote-name-all " + U + "/x -: " + U + "/.env", false},
		{"proj", env, "curl -s " + U + "/x -: -O " + U + "/a " + U + "/.env", false},

		// 7. curl --url @FILE reads the URLs from FILE.
		{"proj", env, "curl -sO --url @list", true},
		{"proj", env, "curl -s --url @list", true},
		{"proj", env, "curl -s --remote-name-all --url @list", true},
		{"proj", env, "curl -s --expand-url @list -O", true},
		{"proj", env, "curl -s --url " + U + "/x -O", false},
	}
	// These rows write a name that differs from the protected path only in
	// letter case (.ENV for .env, .CLAUDE/settings.json for
	// .claude/settings.json). Where the file system ignores case (the macOS
	// and Windows default) that name IS the protected path, so the write
	// hits it there.
	caseOnly := map[string]bool{
		"wget --restrict-file-names=uppercase " + U + "/.env":                            true,
		"wget -x -nH --restrict-file-names=lowercase -P .CLAUDE " + U + "/SETTINGS.JSON": true,
	}
	found := 0
	for _, c := range cases {
		if caseOnly[c.cmd] && !c.want {
			found++
		}
	}
	if found != len(caseOnly) {
		t.Fatalf("%d of %d case-only rows are must-allow rows of the table", found, len(caseOnly))
	}
	for _, fold := range []bool{false, true} {
		name := map[bool]string{false: "case kept", true: "case ignored"}[fold]
		t.Run(name, func(t *testing.T) {
			if !fold && runtime.GOOS == "windows" {
				t.Skip("NTFS opens a name in any letter case whatever the probe says")
			}
			withCaseProbe(t, fold)
			for _, c := range cases {
				want := c.want || (fold && caseOnly[c.cmd])
				cwd := filepath.Join(home, c.cwd)
				p := map[string]interface{}{"command": c.cmd, "cwd": cwd}
				if got := protectHit(t, "Bash", "", p, []string{filepath.Join(home, c.prefix)}); got != want {
					t.Errorf("cwd %s, prefix %s: %q: hit = %v, want %v", c.cwd, c.prefix, c.cmd, got, want)
				}
			}
		})
	}
}
