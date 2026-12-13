package engine

import "testing"

// TestR12GuardBraceWords: the guard reads the words bash runs, after brace
// expansion. Each brace shape must get the verdict of its expanded twin
// (rm -rf {/,x} is rm -rf / x), and a brace list of safe targets stays
// allowed.
func TestR12GuardBraceWords(t *testing.T) {
	cwd := t.TempDir()
	twins := []struct{ cmd, twin string }{
		{`rm -rf {/,x}`, `rm -rf / x`},
		{`rm -rf {x,/}`, `rm -rf x /`},
		{`rm -rf {/,}`, `rm -rf /`},
		{`rm -rf / ""`, `rm -rf /`},
		{`rm -rf /{,}`, `rm -rf / /`},
		{`rm -rf {~,x}`, `rm -rf ~ x`},
		{`rm -rf {x,{y,/}}`, `rm -rf x y /`},
		{`rm -{r,f} /`, `rm -r -f /`},
		{`{rm,-rf,/}`, `rm -rf /`},
		{`sudo rm -rf {/,x}`, `sudo rm -rf / x`},
		{`chmod -R 777 {/,x}`, `chmod -R 777 / x`},
		{`chown -R u {/etc,x}`, `chown -R u /etc x`},
		{`dd if=x {of=/dev/sda,x}`, `dd if=x of=/dev/sda`},
		{`bash -c 'rm -rf {/,x}'`, `bash -c 'rm -rf / x'`},
	}
	for _, r := range twins {
		got, why := ClassifyGuardCommand(r.cmd, cwd)
		want, _ := ClassifyGuardCommand(r.twin, cwd)
		if want == "allow" {
			t.Fatalf("twin %q is allowed; the row tests nothing", r.twin)
		}
		if got != want {
			t.Errorf("%q -> %s (%s); twin %q -> %s", r.cmd, got, why, r.twin, want)
		}
	}
	allow := []string{
		`rm -rf {build,dist}`,
		`rm -rf node_modules/{a,b}`,
		`rm -f {a,b}.txt`,
		`echo {/,x}`,
		`mkdir -p src/{a,b}`,
	}
	for _, cmd := range allow {
		if got, why := ClassifyGuardCommand(cmd, cwd); got != "allow" {
			t.Errorf("%q -> %s (%s), want allow", cmd, got, why)
		}
	}
	// A quoted brace is not expanded: rm -rf '{/,x}' deletes the directory
	// "{" under the working directory, the verdict of any other name there.
	// That verdict depends on the directory (allow under /tmp, ask under the
	// macOS per-user temporary directory /var/folders/.../T), so the row is
	// held to its literal twin, not to allow.
	got, why := ClassifyGuardCommand(`rm -rf '{/,x}'`, cwd)
	twin, _ := ClassifyGuardCommand(`rm -rf 'x'`, cwd)
	if got != twin || got == "deny" {
		t.Errorf("%q -> %s (%s); literal twin %q -> %s, and neither may deny", `rm -rf '{/,x}'`, got, why, `rm -rf 'x'`, twin)
	}
	// Under /tmp, a temporary directory on every system, it is allowed.
	if got, why := ClassifyGuardCommand(`rm -rf '{/,x}'`, "/tmp/r12-brace"); got != "allow" {
		t.Errorf("%q in /tmp/r12-brace -> %s (%s), want allow", `rm -rf '{/,x}'`, got, why)
	}
}
