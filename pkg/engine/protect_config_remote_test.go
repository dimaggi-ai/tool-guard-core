package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDownloadConfigOnRemoteMount: a curl or wget config file on a network
// or FUSE mount is not read, since the system is not asked about such a
// path; the file counts as one the check cannot read, so the call is denied
// as for an unreadable file. The same harmless file outside the mount is
// read and allowed.
func TestDownloadConfigOnRemoteMount(t *testing.T) {
	netRemoteOnce.Do(loadRemoteMounts)
	saved := netRemoteMounts
	t.Cleanup(func() { netRemoteMounts = saved; fsTrace = nil })

	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-unused"))
	t.Setenv("CURL_HOME", "")
	os.Unsetenv("CURL_HOME")
	t.Setenv("WGETRC", "")
	os.Unsetenv("WGETRC")
	savedHome := accountHomeDir
	accountHomeDir = func() string { return home }
	t.Cleanup(func() { accountHomeDir = savedHome })

	claude := filepath.Join(home, ".claude")
	mnt := filepath.Join(home, "mnt")
	local := filepath.Join(home, "local")
	for _, d := range []string{claude, mnt, local, filepath.Join(home, "w")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{mnt, local} {
		if err := os.WriteFile(filepath.Join(dir, "harmless.rc"), []byte("silent\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "w.rc"), []byte("tries = 3\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	netRemoteMounts = append(append([]string{}, saved...), strings.TrimRight(netInternal(filepath.ToSlash(mnt)), "/"))
	var asked []string
	fsTrace = func(op, p string) {
		if p == mnt || strings.HasPrefix(p, mnt+string(filepath.Separator)) {
			asked = append(asked, op+" "+p)
		}
	}

	const U = "https://x.test/settings.json"
	// Quoted, so that the backslashes of a Windows path stay in the word.
	q := func(p string) string { return "'" + p + "'" }
	cases := []struct {
		cmd  string
		want bool
	}{
		{"curl -K " + q(filepath.Join(mnt, "harmless.rc")) + " -O " + U, true},
		{"wget --config=" + q(filepath.Join(mnt, "w.rc")) + " " + U, true},
		{"CURL_HOME=" + q(mnt) + " curl -O " + U, true},
		{"WGETRC=" + q(filepath.Join(mnt, "w.rc")) + " wget " + U, true},
		{"curl -K " + q(filepath.Join(local, "harmless.rc")) + " -O " + U, false},
		{"wget --config=" + q(filepath.Join(local, "w.rc")) + " " + U, false},
		{"WGETRC=" + q(filepath.Join(local, "w.rc")) + " wget " + U, false},
	}
	for _, c := range cases {
		p := map[string]interface{}{"command": c.cmd, "cwd": filepath.Join(home, "w")}
		if got := protectHit(t, "Bash", "", p, []string{claude}); got != c.want {
			t.Errorf("%q: hit = %v, want %v", c.cmd, got, c.want)
		}
	}
	if len(asked) > 0 {
		t.Errorf("lookups reached the mount: %v", asked)
	}
}
