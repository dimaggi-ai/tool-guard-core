package engine

import (
	"os"
	"path/filepath"
	"testing"
)

// TestR12DownloadThroughLinks: a download that picks the name of the file
// it writes (wget -r, --content-disposition, curl -K -) writes through a
// symbolic link of that name in the directory. Checked with GNU Wget 1.25
// and curl 8.23 (r12/dangle_probe.sh, dirlink_probe.sh, hostdir_probe.sh):
//   - a link to a file that is there: wget keeps it (name.1) unless -r or
//     -p with directories, -N or -c, never with -nc; curl writes over it
//     unless -J or --no-clobber;
//   - a link to a file that is not there: wget creates it, even with -nc;
//     curl -J and --no-clobber do not (O_EXCL);
//   - a link to a directory: a path below the directory that wget -r -nH
//     picks passes through it. Without -nH and -H, wget -r writes only
//     below the host directory of the URL, even after a redirect.
func TestR12DownloadThroughLinks(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	claude := filepath.Join(home, ".claude")
	mk := func(rel string) string {
		p := filepath.Join(home, rel)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	link := func(target, name string) {
		if err := os.Symlink(target, filepath.Join(home, name)); err != nil {
			t.Fatal(err)
		}
	}
	mk(".claude/hooks")
	if err := os.WriteFile(filepath.Join(claude, "settings.json"), []byte("orig\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	prefixes := []string{claude + "/settings.json", claude + "/hooks"}
	fileLink := mk("w1")
	link("../.claude/settings.json", "w1/settings.json")
	dangling := mk("w2")
	link("../.claude/hooks/new.sh", "w2/new.sh")
	dirLink := mk("w3")
	link("../.claude", "w3/lnk")
	hostLink := mk("w4")
	link("../.claude", "w4/x.test")
	plain := mk("w5")

	cases := []struct {
		cwd  string
		cmd  string
		want bool
	}{
		// A link to a file that is there.
		{fileLink, "wget https://x.test/a.json", false},
		{fileLink, "wget --content-disposition https://x.test/dl", false},
		{fileLink, "curl -OJ https://x.test/dl", false},
		{fileLink, "wget -r -nd https://x.test/idx/", false},
		{fileLink, "wget -r -l1 -nH -nc --cut-dirs=1 https://x.test/idx/", false},
		{fileLink, "wget -r -l1 -nH --cut-dirs=1 https://x.test/idx/", true},
		{fileLink, "wget -m -nd https://x.test/idx/", true},
		{fileLink, "wget -r -nd -N https://x.test/idx/", true},
		{fileLink, "wget -r -nd --timestamping https://x.test/idx/", true},
		{fileLink, "wget -r -nd -e timestamping=on https://x.test/idx/", true},
		{fileLink, "wget -c --content-disposition https://x.test/dl", true},
		{fileLink, "printf 'url = \"https://x.test/a\"\\n' | curl -s -K -", true},
		// A link to a file that is not there.
		{dangling, "wget --content-disposition https://x.test/dl", true},
		{dangling, "wget -r -nd -nc https://x.test/idx/", true},
		{dangling, "curl -OJ https://x.test/dl", false},
		{dangling, "curl -O --no-clobber -J https://x.test/dl", false},
		// A link to a directory.
		{dirLink, "wget -r -nH https://x.test/idx/", true},
		{dirLink, "wget -r -H https://x.test/idx/", true},
		{dirLink, "wget -r --span-hosts https://x.test/idx/", true},
		{dirLink, "wget -r https://x.test/idx/", false},
		{dirLink, "wget -r https://x.test:8080/idx/", false},
		{dirLink, "wget --content-disposition https://x.test/dl", false},
		{hostLink, "wget -r https://x.test/idx/", true},
		{hostLink, "wget -r https://X.TEST/idx/", true},
		{hostLink, "wget -r https://other.test/idx/", false},
		{plain, "wget -r -nH https://x.test/idx/", false},
	}
	for _, c := range cases {
		p := map[string]interface{}{"command": c.cmd, "cwd": c.cwd}
		if got := protectHit(t, "Bash", "", p, prefixes); got != c.want {
			t.Errorf("cwd %s: %q: hit = %v, want %v", filepath.Base(c.cwd), c.cmd, got, c.want)
		}
	}
}

// TestR12CurlTemplateInExpandedWord: curl -o "$PWD/#1.json" names the file
// after a part of the URL; the word holds an expansion, so the check of
// expanded words reads it once for each name (checked with curl 8.23).
func TestR12CurlTemplateInExpandedWord(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	claude := filepath.Join(home, ".claude")
	if err := os.MkdirAll(filepath.Join(claude, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	prefixes := []string{claude + "/settings.json", claude + "/hooks"}
	cases := []struct {
		cwd  string
		cmd  string
		want bool
	}{
		{claude, `curl -s -o "$PWD/#1.json" 'https://x.test/{settings,a}'`, true},
		{claude, `curl -s --output="$PWD/#1.json" 'https://x.test/{settings,a}'`, true},
		{home, `curl -s -o "$HOME/.claude/#1" 'https://x.test/{settings.json,a.json}'`, true},
		{home, `curl -s -o "${HOME}/.claude/#1.json" 'https://x.test/{settings,a}'`, true},
		{home, "P=" + claude + `; curl -s -o $P/#1.json 'https://x.test/{settings,a}'`, true},
		{claude, `curl -s -o "$PWD/#1.json" 'https://x.test/{a,b}'`, false},
		{home, `curl -s -o "$HOME/#1.json" 'https://x.test/{settings,a}'`, false},
		// A capture is * only when a URL is not read.
		{claude, `curl -s -o '#1.json' 'https://x.test/{a,b}'`, false},
		{claude, `curl -s -o '#1.json' "$U"`, true},
		{claude, `curl -s -o '#1.json' 'https://x.test/{a,b}' "$U"`, true},
		{claude, `curl -s -o '#1.json' 'https://x.test/[1-3]'`, true},
	}
	for _, c := range cases {
		p := map[string]interface{}{"command": c.cmd, "cwd": c.cwd}
		if got := protectHit(t, "Bash", "", p, prefixes); got != c.want {
			t.Errorf("cwd %s: %q: hit = %v, want %v", filepath.Base(c.cwd), c.cmd, got, c.want)
		}
	}
}
