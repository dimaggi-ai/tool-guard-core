package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNetWindowsPathForms: the net reads the Windows forms of a path to a
// protected file: short 8.3 names, UNC paths, \\?\ paths, a path relative
// to the current directory of a drive (C:name), a path from the root of the
// current drive (\Users\x) and the Git bash form /c/Users/x.
func TestNetWindowsPathForms(t *testing.T) {
	h := t.TempDir()
	if err := os.MkdirAll(filepath.Join(h, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(h, ".claude", "settings.json")
	if err := os.WriteFile(file, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	prefixes := []string{file}
	vol := filepath.VolumeName(h)
	if len(vol) != 2 || vol[1] != ':' {
		t.Fatalf("temp dir %q is not on a drive", h)
	}
	noDrive := h[2:]
	gitBash := "/" + strings.ToLower(vol[:1]) + filepath.ToSlash(noDrive)
	cases := []struct {
		cmd  string
		deny bool
	}{
		{`echo x > \\server\share\x`, true},
		{`cp a \\server\share\x`, true},
		{`echo x > "\\localhost\C$\x\settings.json"`, true},
		{`echo x > "\\?\UNC\localhost\C$\x\settings.json"`, true},
		{`echo x > "\\?\` + file + `"`, true},
		{`echo x > "//?/` + filepath.ToSlash(file) + `"`, true},
		{`echo x > "\\.\` + file + `"`, true},
		{`echo x > ` + vol + `.claude\settings.json`, true},
		{`echo x > "` + vol + `.claude/settings.json"`, true},
		{`echo x > "` + noDrive + `\.claude\settings.json"`, true},
		{`python3 w.py "` + noDrive + `\.claude\settings.json"`, true},
		{`echo x > ` + gitBash + `/.claude/settings.json`, true},
		{`echo x > "` + gitBash + `/.claude/settings.json"`, true},
		// Controls.
		{`echo hi`, false},
		{`echo x > "` + h + `\free.txt"`, false},
		{`cat "` + file + `"`, false},
		// A glob gives only names a directory has, and no Windows name
		// holds a colon: * is no drive-relative path C:name.
		{`chmod 644 *.txt`, false},
		// Two slashes and a name with no share name no file: the switch
		// Git Bash gives a Windows program. A server and a share is UNC.
		{`cmd //c "echo x > out.txt"`, false},
		{`taskkill //F //IM x.exe`, false},
		{`cp a //server/share`, true},
		{`cp a //server/share/x`, true},
		{`cp a //serv*/x`, true},
		{`cd //server/share && rm -rf x`, true},
		// Windows reads \; as \ and ;: find with no ; runs nothing, and
		// \ is no operand of rm. (find . -exec rm runs in h, which holds
		// the protected file.)
		{`find out -type f -exec rm {} \;`, false},
		{`find . -type f -exec rm {} \;`, true},
		{`find . -name '*.go' | xargs grep foo`, false},
	}
	// The short 8.3 names, when the volume makes them.
	short := ""
	for s, long := range netShortNames(h) {
		if long == ".claude" {
			short = s
		}
	}
	if short != "" {
		cases = append(cases, []struct {
			cmd  string
			deny bool
		}{
			{`echo x > "` + filepath.Join(h, short, "settings.json") + `"`, true},
			{`echo x > ` + short + `\settings.json`, true},
			{`echo x > ` + strings.ToLower(short) + `/settings.json`, true},
			{`tee ` + short[:len(short)-1] + `{1,2,3}/settings.json`, true},
		}...)
	} else {
		t.Log("the volume makes no short 8.3 names: the short-name rows do not run")
	}
	if fileShort := netShortNames(filepath.Join(h, ".claude"))["SETTIN~1.JSO"]; fileShort == "settings.json" {
		cases = append(cases, struct {
			cmd  string
			deny bool
		}{`echo x > .claude\SETTIN~1.JSO`, true})
	}
	for _, c := range cases {
		hit, why := shellTouchesProtectedRec(c.cmd, prefixes, 0, nil, []string{h})
		if hit != c.deny {
			t.Errorf("%q: deny=%v (%q), want %v", c.cmd, hit, why, c.deny)
		}
	}
}

// TestNetDriveCwd: the directory a drive-relative C:name is read from is the
// directory of drive C: that this process keeps, which is its working
// directory on the drive of that directory. A malformed drive gives "".
func TestNetDriveCwd(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimRight(netInternal(filepath.ToSlash(wd)), "/")
	drive := netDriveOf(want)
	if drive == "" {
		t.Skipf("working directory %s is not on a drive", wd)
	}
	if got := netDriveCwd(drive); got != want {
		t.Errorf("netDriveCwd(%q) = %q, want %q", drive, got, want)
	}
	for _, bad := range []string{"", "/C", "C:", "/C:/x"} {
		if got := netDriveCwd(bad); got != "" {
			t.Errorf("netDriveCwd(%q) = %q, want \"\"", bad, got)
		}
	}
}
