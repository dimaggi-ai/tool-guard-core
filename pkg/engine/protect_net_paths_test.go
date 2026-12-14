package engine

import (
	"path/filepath"
	"testing"
)

// withNetWindows sets netWindows for one test. It first waits for the checks
// still running (protectRunning): a check that an earlier test stopped waiting
// for reads netWindows.
func withNetWindows(t *testing.T, on bool) {
	t.Helper()
	protectRunning.Wait()
	old := netWindows
	netWindows = on
	t.Cleanup(func() {
		protectRunning.Wait()
		netWindows = old
	})
}

// TestNetInternalWindowsForms: with the Windows reading on, a drive path,
// a \\?\ or \\.\ path and a UNC path each get the one net form, whatever
// slashes and drive case they are written with.
func TestNetInternalWindowsForms(t *testing.T) {
	withNetWindows(t, true)
	for _, c := range []struct{ in, want string }{
		{`C:\Users\x`, "/C:/Users/x"},
		{`c:/Users/x`, "/C:/Users/x"},
		{`C:`, "/C:"},
		{`d:\`, "/D:/"},
		{`\\?\C:\Users\x`, "/C:/Users/x"},
		{`//./c:/x`, "/C:/x"},
		{`\\?\UNC\server\share\x`, "/UNC/server/share/x"},
		{`\\?\unc\server\share`, "/UNC/server/share"},
		{`\\server\share\x`, "/UNC/server/share/x"},
		{`///server/share`, "/UNC/server/share"},
		// Not a drive path: a name with a colon later, a relative path, a
		// path from the root of the current drive.
		{`C:x`, "C:x"},
		{`ab:\x`, "ab:/x"},
		{`rel\x`, "rel/x"},
		{`\Users\x`, "/Users/x"},
		{`1:\x`, "1:/x"},
	} {
		if got := netInternal(c.in); got != c.want {
			t.Errorf("netInternal(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestNetOSPathWindows: a net path names a file of the system only under a
// drive or a UNC share; the root and the other paths under it name none.
func TestNetOSPathWindows(t *testing.T) {
	withNetWindows(t, true)
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"/C:", "C:/", true},
		{"/C:/Users/x", filepath.FromSlash("C:/Users/x"), true},
		{"/UNC/server/share/x", filepath.FromSlash("//server/share/x"), true},
		{"/", "", false},
		{"/Users/x", "", false},
		{"/C:x", "", false},
		{"/CD:/x", "", false},
	} {
		got, ok := netOSPath(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("netOSPath(%q) = %q, %v, want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
	for _, c := range []struct{ in, want string }{
		{"/C:/Users/x", "/C:"},
		{"/C:", "/C:"},
		{"/C:x", ""},
		{"/UNC/server", ""},
		{"/tmp/x", ""},
		{"C:/x", ""},
	} {
		if got := netDriveOf(c.in); got != c.want {
			t.Errorf("netDriveOf(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// Off Windows there is no drive current directory to read.
	for _, d := range []string{"", "/C", "/C:/x"} {
		if got := netDriveCwd(d); got != "" {
			t.Errorf("netDriveCwd(%q) = %q, want empty", d, got)
		}
	}
}

// TestNetInternalOffWindows: off Windows a path is its own net form.
func TestNetInternalOffWindows(t *testing.T) {
	withNetWindows(t, false)
	for _, p := range []string{`C:\Users\x`, `\\server\share`, "/tmp/x"} {
		if got := netInternal(p); got != p {
			t.Errorf("netInternal(%q) = %q, want it unchanged", p, got)
		}
		if got, ok := netOSPath(p); got != p || !ok {
			t.Errorf("netOSPath(%q) = %q, %v, want it unchanged", p, got, ok)
		}
	}
}

// TestRootedWordAndGuardNameKey: with the Windows reading on, a drive word
// in either slash form names its own place, so it is not joined onto the
// working directory of the call, and that directory is read in its native
// form. With the reading off, C:/x is a relative path.
func TestRootedWordAndGuardNameKey(t *testing.T) {
	withNetWindows(t, false)
	for w, want := range map[string]bool{"/x": true, "C:/x": false, `C:\x`: false, "x": false} {
		if got := rootedWord(w); got != want {
			t.Errorf("off: rootedWord(%q) = %v, want %v", w, got, want)
		}
	}
	if got := guardNameKey("C:/x", "/w"); got != "/w/C:/x" {
		t.Errorf("off: guardNameKey(C:/x, /w) = %q", got)
	}
	withNetWindows(t, true)
	for w, want := range map[string]bool{"/x": true, "C:/x": true, `C:\x`: true, "//srv/share/x": true, "x": false, "./x": false} {
		if got := rootedWord(w); got != want {
			t.Errorf("on: rootedWord(%q) = %v, want %v", w, got, want)
		}
	}
	for _, c := range []struct{ p, cwd, want string }{
		{"x", `C:\w`, "C:/w/x"},
		{`.\x`, `C:\w`, "C:/w/x"},
		{`..\x`, `C:\w\sub`, "C:/w/x"},
		{`C:\y\..\z`, `C:\w`, "C:/z"},
		{"D:/z", `C:\w`, "D:/z"},
		{"/c/z", `C:\w`, "/c/z"},
		{"x", "C:/w", "C:/w/x"},
	} {
		if got := guardNameKey(c.p, c.cwd); got != c.want {
			t.Errorf("on: guardNameKey(%q, %q) = %q, want %q", c.p, c.cwd, got, c.want)
		}
	}
}
