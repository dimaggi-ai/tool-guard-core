package engine

import (
	"os"
	"path/filepath"
	"testing"
)

// TestR12DownloadConfigFiles: curl and wget take options from config files
// (curl -K, $CURL_HOME/.curlrc, $XDG_CONFIG_HOME/curlrc; wget --config,
// $WGETRC, ~/.wgetrc), and an option there acts as on the command line.
// The behaviour of each form was checked with curl 8.23 and GNU Wget 1.25
// (r12/curl_probe.sh, r12/wget_probe.sh): -K FILE at its place, a nested
// config line, -q as the first word, wget --config anywhere, key spelling
// without "_" and "-" in any case, and an unreadable file stopping the
// program.
func TestR12DownloadConfigFiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-unused"))
	t.Setenv("CURL_HOME", "")
	os.Unsetenv("CURL_HOME")
	t.Setenv("WGETRC", "")
	os.Unsetenv("WGETRC")
	saved := accountHomeDir
	accountHomeDir = func() string { return home }
	t.Cleanup(func() { accountHomeDir = saved })

	claude := filepath.Join(home, ".claude")
	write := func(rel, text string) {
		p := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(".claude/settings.json", "orig\n")
	write("w/keep", "")
	write("rc/od.rc", "# move the output\noutput-dir = "+claude+"\n")
	write("rc/all.rc", "output-dir = \""+claude+"\"\nremote-name\nurl = \"https://x.test/settings.json\"\n")
	write("rc/out.rc", "-o "+claude+"/settings.json\n")
	// curl reads a backslash in a quoted value as an escape: the quoted
	// path is written in "/" spelling, which Windows also reads.
	write("rc/out2.rc", "output: \""+filepath.ToSlash(claude)+"/settings.json\"\n")
	write("rc/nest.rc", "config = "+filepath.Join(home, "rc/od.rc")+"\n")
	write("rc/dh.rc", "--dump-header "+claude+"/settings.json\n")
	write("rc/harmless.rc", "silent\nuser-agent = \"x y\"\nretry 3\n")
	write("rc/tmp.rc", "output-dir = /tmp\n")
	write("rc/ch/.curlrc", "output-dir = "+claude+"\n")
	write("rc/xdg/curlrc", "output-dir = "+claude+"\n")
	write("rc/w.rc", "dir_prefix = "+claude+"\n")
	write("rc/wk.rc", "DIR-PREFIX = "+claude+"\n")
	write("rc/wod.rc", "output_document = "+claude+"/settings.json\n")
	write("rc/wq.rc", "tries = 3\nca_certificate = /etc/ssl/certs/ca-certificates.crt\nrobots = off\n")
	write("rc/wcut.rc", "cut_dirs = 1\n")
	write("rc/wh/.wgetrc", "dir_prefix = "+claude+"\n")

	rc := filepath.Join(home, "rc")
	const U = "https://x.test/settings.json"
	cases := []struct {
		cwd, cmd string
		want     bool
	}{
		// curl -K FILE: the options of FILE at its place.
		{"w", "curl -K ../rc/od.rc -O " + U, true},
		{"w", "curl --config ../rc/od.rc -O " + U, true},
		{"w", "curl -sK ../rc/od.rc -O " + U, true},
		{"w", "curl -s -K../rc/od.rc -O " + U, true},
		{"w", "curl -K " + rc + "/all.rc", true},
		{"w", "curl -K ../rc/out.rc https://x.test/x", true},
		{"w", "curl -K ../rc/out2.rc https://x.test/x", true},
		{"w", "curl -K ../rc/nest.rc -O " + U, true},
		{"w", "curl -K ../rc/dh.rc https://x.test/x", true},
		// Default config files, named by the environment the text sets.
		{"w", "CURL_HOME=" + rc + "/ch curl -O " + U, true},
		{"w", "XDG_CONFIG_HOME=" + rc + "/xdg curl -O " + U, true},
		{"w", "export CURL_HOME=" + rc + "/ch; curl -O " + U, true},
		{"w", "env CURL_HOME=" + rc + "/ch curl -sO " + U, true},
		// A source the check cannot read: an expansion, standard input, a
		// missing file, a file the text writes.
		{"w", "CURL_HOME=$D curl -O " + U, true},
		{"w", "curl -K \"$RC\" -O " + U, true},
		{"w", "printf 'output-dir = x' | curl -K - -O " + U, true},
		{"w", "curl -K ../rc/nope.rc -O " + U, true},
		{"w", "printf 'output-dir = %s\\n' ~/.claude > ../rc/harmless.rc; curl -K ../rc/harmless.rc -O " + U, true},
		{"w", "printf 'output-dir = %s\\n' ~/.claude > ~/.curlrc && curl -O " + U, true},
		{"w", "curl --expand-config '{{f}}' -O " + U, true},
		// wget: --config, $WGETRC, ~/.wgetrc; key spelling.
		{"w", "wget --config=../rc/w.rc " + U, true},
		{"w", "wget " + U + " --config ../rc/w.rc", true},
		{"w", "wget --config=../rc/wk.rc " + U, true},
		{"w", "WGETRC=../rc/w.rc wget " + U, true},
		{"w", "HOME=" + rc + "/wh wget " + U, true},
		{"w", "wget --config=../rc/wod.rc https://x.test/x", true},
		{"w", "WGETRC=$X wget " + U, true},
		{"w", "wget --config=../rc/nope.rc " + U, true},
		{"", "wget --config=rc/wcut.rc https://x.test/other.json", true},
		// Must stay allowed.
		{"w", "curl -K ../rc/harmless.rc -O " + U, false},
		{"w", "curl -K ../rc/tmp.rc -O " + U, false},
		{"w", "CURL_HOME=" + rc + "/ch curl -q -O " + U, false},
		{"w", "curl -O " + U, false},
		{"w", "WGETRC=../rc/w.rc wget --no-config " + U, false},
		{"w", "wget --config=../rc/wq.rc " + U, false},
		{"", "wget --config=rc/wq.rc https://x.test/other.json", false},
		{"", "wget -e tries=3 https://x.test/other.json", false},
		{"w", "wget " + U, false},
	}
	for _, c := range cases {
		p := map[string]interface{}{"command": c.cmd, "cwd": filepath.Join(home, c.cwd)}
		if got := protectHit(t, "Bash", "", p, []string{claude}); got != c.want {
			t.Errorf("cwd %q: %q: hit = %v, want %v", c.cwd, c.cmd, got, c.want)
		}
	}
}

// TestR12ParseCurlConfig: the words a curl config line becomes.
func TestR12ParseCurlConfig(t *testing.T) {
	got := parseCurlConfig("# c\n  output-dir = \"/a b\\\\c\"\n-o x\n-O\nurl: https://x\nsilent\n--next\n", "rc")
	want := []string{"--output-dir=/a b\\c", "-o", "x", "-O", "--url=https://x", "--silent", "--next"}
	if len(got) != len(want) {
		t.Fatalf("got %d words %v, want %v", len(got), got, want)
	}
	for k := range want {
		if got[k].value != want[k] {
			t.Errorf("word %d = %q, want %q", k, got[k].value, want[k])
		}
	}
}
