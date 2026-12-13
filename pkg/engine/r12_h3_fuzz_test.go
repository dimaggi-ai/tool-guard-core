package engine

// R12 hunter H3 native fuzz targets for knownStream, homeAssignments and
// decodeWindowsShellEscapes, plus a public-entry monotonicity target.
//
// Run each for 60 s:
//   go test -run='^$' -fuzz=FuzzKnownStream -fuzztime=60s ./pkg/engine
//   go test -run='^$' -fuzz=FuzzHomeAssignments -fuzztime=60s ./pkg/engine
//   go test -run='^$' -fuzz=FuzzHomeEndToEnd -fuzztime=60s ./pkg/engine
//   go test -run='^$' -fuzz=FuzzDecodeWindowsShellEscapes -fuzztime=60s ./pkg/engine
//   go test -run='^$' -fuzz=FuzzStreamEndToEnd -fuzztime=60s ./pkg/engine

import (
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

var h3StreamSeeds = []string{
	"echo x > /dev/stdout",
	"echo x 1<prot/f > /dev/stdout",
	"exec 1<prot/f; echo x > /dev/stdout",
	"exec 3<prot/f; exec 1>&$((3)); echo x > /dev/stdout",
	"n=3; exec 3<prot/f; exec 1>&$n; echo x > /dev/stdout",
	"echo x 2<>prot/f 2>/dev/stderr",
	"cat <<EOF > /dev/stdout\nx\nEOF",
	"echo x < a > /dev/stderr",
	"echo x 2>&1 > /dev/stderr",
	"{ echo x > /dev/stdout; } 1<prot/f",
	"echo x 1<&3 >/dev/fd/1",
	"echo x >&0 > /proc/self/fd/1",
	"echo x {fd}<prot/f > /dev/stdout",
	"echo x &> /dev/stdout",
}

var h3StreamPaths = []string{
	"/dev/stdout", "/dev/stderr", "/dev/fd/1", "/dev/fd/2", "/proc/self/fd/1",
	"/proc/thread-self/fd/2", "/dev//stdout", "/dev/./stderr", "/dev/fd/01", "/dev/fd/3",
	"/dev/stdin", "/tmp/x", "",
}

func FuzzKnownStream(f *testing.F) {
	for _, c := range h3StreamSeeds {
		for _, p := range h3StreamPaths {
			f.Add(c, p)
		}
	}
	f.Fuzz(func(t *testing.T, cmd, p string) {
		if len(cmd) > 2000 || len(p) > 300 {
			return
		}
		toks := tokenizeShellZsh(cmd)
		got := knownStream(p, toks)
		// deterministic
		if again := knownStream(p, toks); again != got {
			t.Fatalf("not deterministic: %q %q", cmd, p)
		}
		if !got {
			// a harmless prefix never turns "not a known stream" into one
			if knownStream(p, tokenizeShellZsh("true; "+cmd)) {
				t.Fatalf("harmless prefix turned false into true: cmd=%q p=%q", cmd, p)
			}
			return
		}
		// true: p must be a stream device name, and no redirection may read into fd >= 1
		if !streamTargetRe.MatchString(collapseSlashDots(p)) {
			t.Fatalf("true for a non-stream path %q", p)
		}
		for _, tk := range toks {
			if tk.kind == tokRedirRead && tk.fd != "" && strings.TrimLeft(tk.fd, "0") != "" {
				t.Fatalf("true although fd %q is opened for reading: cmd=%q p=%q", tk.fd, cmd, p)
			}
		}
		// prefix and suffix commands keep the answer
		if !knownStream(p, tokenizeShellZsh("true; "+cmd)) {
			t.Fatalf("harmless prefix turned true into false: cmd=%q p=%q", cmd, p)
		}
	})
}

func FuzzHomeAssignments(f *testing.F) {
	for _, c := range []string{
		"HOME=/tmp/x; echo x > ~/f", "HOME=/ ; echo", "HOME=// ; echo", "HOME=prot; echo", "HOME=\"/a b\"; true",
		"export HOME=/x", "HOME+=/x", "read HOME", "printf -v HOME %s /x", "HOME=$X/y", "HOME=/tmp/'x'",
		"env HOME=/x sh -c true", "A=1 HOME=/x B=2 cmd", "HOME=/x/ ", "HOME=", "HOME=~/x", "HOME=`pwd`/x",
	} {
		f.Add(c)
	}
	f.Fuzz(func(t *testing.T, cmd string) {
		if len(cmd) > 2000 {
			return
		}
		toks := tokenizeShellZsh(cmd)
		vals, dyn := homeAssignments(toks)
		for _, v := range vals {
			if !strings.HasPrefix(v, "/") {
				t.Fatalf("value %q is not absolute (cmd %q)", v, cmd)
			}
			if strings.HasSuffix(v, "/") {
				t.Fatalf("value %q keeps a trailing slash (cmd %q)", v, cmd)
			}
		}
		v2, d2 := homeAssignments(tokenizeShellZsh("true; " + cmd))
		if !reflect.DeepEqual(vals, v2) && !(len(vals) == 0 && len(v2) == 0) || dyn != d2 {
			t.Fatalf("harmless prefix changed the result: %q: %v/%v vs %v/%v", cmd, vals, dyn, v2, d2)
		}
	})
}

// FuzzHomeEndToEnd: `HOME=V; echo x > ~/W` writes the cleaned path V/W (V
// relative is read from the directory of the shell). When that path is
// under the protected directory, the public check must report it.
func FuzzHomeEndToEnd(f *testing.F) {
	if runtime.GOOS == "windows" {
		f.Skip("posix paths")
	}
	root, err := filepath.EvalSymlinks(f.TempDir())
	if err != nil {
		f.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "prot"), 0o755); err != nil {
		f.Fatal(err)
	}
	f.Setenv("HOME", filepath.Join(root, "home"))
	withCaseProbeF(f)
	old, _ := os.Getwd()
	if err := os.Chdir(root); err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = os.Chdir(old) })
	prot := root + "/prot"
	rel := strings.TrimPrefix(root, "/")
	for _, s := range [][2]string{
		{"prot", "f"}, {".", "prot/f"}, {"..", path.Base(root) + "/prot/f"}, {"/", rel + "/prot/f"}, {"//", rel + "/prot/f"},
		{root, "prot/f"}, {root + "/", "prot/f"}, {root + "/prot", "f"}, {root + "/free/..", "prot/f"},
		{root + "/free", "f"}, {"./prot", "f"}, {"prot/", "f"}, {"prot/.", "f"}, {"free/../prot", "f"},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, v, w string) {
		if v == "" || w == "" || len(v) > 200 || len(w) > 200 {
			return
		}
		for _, s := range []string{v, w} {
			for _, r := range s {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '/' || r == '-' || r == '_') {
					return
				}
			}
		}
		cmd := "HOME=" + v + "; echo x > ~/" + w
		eff := v
		if !strings.HasPrefix(v, "/") {
			eff = root + "/" + v
		}
		target := path.Clean(eff + "/" + w)
		if !strings.HasPrefix(target, prot+"/") {
			return
		}
		if hit, _ := shellTouchesProtected(cmd, []string{prot}); !hit {
			t.Fatalf("write to %s not reported for %q", target, cmd)
		}
	})
}

func withCaseProbeF(f *testing.F) {
	old := setCaseProbe(func(string) bool { return false })
	f.Cleanup(func() { setCaseProbe(old) })
}

var h3DecodeSeeds = []string{
	`C:\prot\x41`, `C:\prot\001\f`, `C:\prot\1.txt`, `C:\x70rot\f`, `\x5cx41`, `\u0070\U00000072`, `\0`, `\x0`,
	`C:\a\x41\`, `\x2fprot`, `\057prot`, `\\x41`, `a\1b\2/c`, `\U7FFFFFFF`, `\uD800`, `\777`, `\0777`, "",
}

func FuzzDecodeWindowsShellEscapes(f *testing.F) {
	for _, s := range h3DecodeSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := decodeWindowsShellEscapes(s)
		locs := shellEscapeRe.FindAllStringIndex(s, -1)
		if len(locs) == 0 {
			if out != s {
				t.Fatalf("changed text with no escape: %q -> %q", s, out)
			}
			return
		}
		// Nothing but escapes is rewritten: text before the first match and
		// after the last match is kept.
		if !strings.HasPrefix(out, s[:locs[0][0]]) {
			t.Fatalf("lost the text before the first escape: %q -> %q", s, out)
		}
		if !strings.HasSuffix(out, s[locs[len(locs)-1][1]:]) {
			t.Fatalf("lost the text after the last escape: %q -> %q", s, out)
		}
		// An escape followed by a separator is a directory name, kept as is.
		for i, l := range locs {
			if l[1] < len(s) && (s[l[1]] == '/' || s[l[1]] == '\\') {
				// The separator may be the backslash that opens the next
				// escape (\u0070\U00000072): that one is consumed by it.
				if i+1 < len(locs) && locs[i+1][0] == l[1] {
					continue
				}
				if !strings.Contains(out, s[l[0]:l[1]+1]) {
					t.Fatalf("directory component %q rewritten: %q -> %q", s[l[0]:l[1]+1], s, out)
				}
			}
		}
		// Only shortens: a decoded escape is never longer than its text.
		if len(out) > len(s) {
			t.Fatalf("output longer than input: %q -> %q", s, out)
		}
		// Separators: the only separator that may disappear is the backslash
		// that opens a decoded escape, so the loss is bounded by the number
		// of decoded escapes.
		seps := func(x string) int { return strings.Count(x, "/") + strings.Count(x, `\`) }
		if seps(out) < seps(s)-len(locs) {
			t.Fatalf("lost more separators than escapes: %q -> %q", s, out)
		}
		// A literal prefix that holds no escape keeps its separators.
		if i := strings.IndexByte(s, '\\'); i > 0 {
			if !strings.HasPrefix(out, s[:i]) {
				t.Fatalf("prefix changed: %q -> %q", s, out)
			}
		}
	})
}

// FuzzStreamEndToEnd: a harmless prefix never turns a protected-path hit
// into an allow, through the public entry.
func FuzzStreamEndToEnd(f *testing.F) {
	if runtime.GOOS == "windows" {
		f.Skip("posix paths")
	}
	root, err := filepath.EvalSymlinks(f.TempDir())
	if err != nil {
		f.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "prot"), 0o755); err != nil {
		f.Fatal(err)
	}
	f.Setenv("HOME", filepath.Join(root, "home"))
	withCaseProbeF(f)
	old, _ := os.Getwd()
	if err := os.Chdir(root); err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = os.Chdir(old) })
	prot := root + "/prot"
	for _, c := range h3StreamSeeds {
		f.Add(c)
		f.Add(strings.ReplaceAll(c, "prot/", prot+"/"))
	}
	for _, c := range []string{
		"HOME=" + prot + "; echo x > ~/f", "HOME=prot; echo x > ~/f", "cd prot; echo x > f", "echo x > prot/f",
		"exec 3<prot/f; echo x > /dev/fd/3", "touch prot/f", "echo x | tee " + prot + "/f", "cp a prot/f",
	} {
		f.Add(c)
	}
	f.Fuzz(func(t *testing.T, cmd string) {
		if len(cmd) > 1500 {
			return
		}
		hit, _ := shellTouchesProtected(cmd, []string{prot})
		if !hit {
			return
		}
		for _, pre := range []string{"true; ", ": ; ", "true\n"} {
			if h2, _ := shellTouchesProtected(pre+cmd, []string{prot}); !h2 {
				t.Fatalf("prefix %q turned a hit into an allow: %q", pre, cmd)
			}
		}
	})
}
