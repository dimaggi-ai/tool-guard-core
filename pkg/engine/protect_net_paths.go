package engine

import (
	"path/filepath"
	"runtime"
	"strings"
)

// Paths in the net (protect_net.go) are POSIX paths that start with "/".
// On Windows a path with a drive, C:\Users\x or C:/Users/x, is held as
// /C:/Users/x: the root "/" holds the drives as directories, and a path
// under it names the same file as the drive path. A UNC path,
// \\server\share\x, is held as /UNC/server/share/x; the check does not
// look into it (remote).

// netWindows is true when the net reads the paths of Windows.
var netWindows = runtime.GOOS == "windows"

func upperDrive(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - 'a' + 'A'
	}
	return c
}

// windowsVolumeWord reports whether a shell word starts with a Windows drive
// or UNC volume (C:\x, C:/x, \\server\share) on Windows, where such a word
// names its own place and is never read under a working directory. On other
// systems it is false: there C:/x is a relative path.
func windowsVolumeWord(v string) bool {
	return netWindows && volumeNameOf(v) != ""
}

// rootedWord reports whether a shell word in "/" spelling names a place
// without the working directory: /x, or on Windows C:/x and //server/share.
func rootedWord(v string) bool {
	return strings.HasPrefix(v, "/") || windowsVolumeWord(v)
}

// gitBashSwitchWord reports a word that Git Bash gives a Windows program as
// a switch: two slashes and a name with no other slash (cmd //c, start
// //wait). Git Bash removes one slash. The word names no file: a UNC path
// needs a host and a share, and the drive form of Git Bash (/c/x) has one
// slash.
func gitBashSwitchWord(p string) bool {
	return len(p) > 2 && p[0] == '/' && p[1] == '/' && p[2] != '/' && !strings.ContainsAny(p[2:], `/\`)
}

// netInternal returns the net form of a path of the system. On a system
// other than Windows it returns the path unchanged. A word of
// gitBashSwitchWord is read with one slash.
func netInternal(p string) string {
	if !netWindows {
		return p
	}
	p = strings.ReplaceAll(p, `\`, "/")
	if strings.HasPrefix(p, "//?/") || strings.HasPrefix(p, "//./") {
		p = p[len("//?/"):]
		if len(p) >= 4 && strings.EqualFold(p[:4], "UNC/") {
			return "/UNC/" + p[4:]
		}
	} else if gitBashSwitchWord(p) {
		return p[1:]
	} else if strings.HasPrefix(p, "//") {
		return "/UNC/" + strings.TrimLeft(p, "/")
	}
	if len(p) >= 2 && isDriveLetter(p[0]) && p[1] == ':' && (len(p) == 2 || p[2] == '/') {
		return "/" + string(upperDrive(p[0])) + ":" + p[2:]
	}
	return p
}

// netOSPath returns the path of the system for a path of the net. ok is
// false for a path that names no file of the system: on Windows the root
// "/" and a path under it that does not start with a drive.
func netOSPath(p string) (string, bool) {
	if !netWindows {
		return p, true
	}
	if len(p) >= 3 && p[0] == '/' && isDriveLetter(p[1]) && p[2] == ':' && (len(p) == 3 || p[3] == '/') {
		if len(p) == 3 {
			return p[1:] + "/", true
		}
		return filepath.FromSlash(p[1:]), true
	}
	if strings.HasPrefix(p, "/UNC/") {
		return filepath.FromSlash("//" + p[len("/UNC/"):]), true
	}
	return "", false
}

// netDriveOf returns the net directory of the drive root of a net path,
// /C: for /C:/Users/x, or "".
func netDriveOf(p string) string {
	if len(p) >= 3 && p[0] == '/' && isDriveLetter(p[1]) && p[2] == ':' && (len(p) == 3 || p[3] == '/') {
		return p[:3]
	}
	return ""
}

// netDriveCwd returns the net path of the current directory of the drive
// /C: that this process has: the system keeps it in the environment, and
// it is the drive root when none is kept. It looks nothing up. "" when it
// is not known.
func netDriveCwd(drive string) string {
	if len(drive) != 3 {
		return ""
	}
	abs, err := filepath.Abs(drive[1:])
	if err != nil {
		return ""
	}
	d := strings.TrimRight(netInternal(filepath.ToSlash(abs)), "/")
	if netDriveOf(d) != drive {
		return ""
	}
	return d
}

// readsBesides reports whether the set can read a byte other than c, or
// end.
func (p *netPattern) readsBesides(set []int32, c byte) bool {
	if p.accepts(set) {
		return true
	}
	for b := 1; b < 256; b++ {
		if byte(b) != c && len(p.step(set, byte(b), false)) > 0 {
			return true
		}
	}
	return false
}

// netRootStarts returns the places a reading that starts with a slash can
// name on Windows, from the states abs after that slash:
//   - \Users\x names the root of the current drive: every drive is read;
//   - the Git bash form /c/Users/x names C:/Users/x;
//   - //?/C:/x and //./C:/x name the drive path.
//
// unc is true when the reading can start with a UNC path, \\server\share,
// which the check does not look into: two slashes, a name and a slash. Two
// slashes and a name with nothing after it name a server and no file: Git
// Bash gives a Windows program such a word as a switch (cmd //c).
func (p *netPattern) netRootStarts(b *netBudget, abs []int32) (out []netWalkState, unc bool) {
	for _, d := range netDriveNames() {
		dir := "/" + d
		out = append(out, netWalkState{dir: dir, set: abs})
		for _, l := range []byte{d[0], d[0] - 'A' + 'a'} {
			if s := p.step(abs, l, false); len(s) > 0 {
				out = append(out, netWalkState{dir: dir, set: s})
			}
		}
	}
	two := p.step(abs, '/', false)
	if len(two) == 0 {
		return out, false
	}
	for _, q := range []byte{'?', '.'} {
		if s := p.step(p.step(two, q, false), '/', false); len(s) > 0 {
			dirs, sets := p.netDriveStarts(s)
			for i := range dirs {
				out = append(out, netWalkState{dir: dirs[i], set: sets[i]})
			}
		}
	}
	return out, len(p.step(p.anyPart(b, two), '/', false)) > 0
}

// stepWritten is step through the atoms whose text is written, not
// matched by a glob. A glob gives only the names a
// directory has, and no Windows name holds a colon; a glob that matches
// nothing stays as its own text, which is no drive either.
func (p *netPattern) stepWritten(set []int32, c byte) []int32 {
	var keep []int32
	for _, x := range set {
		if x == p.accept {
			continue
		}
		switch p.atoms[p.atomOf[x]].kind {
		case aQ, aStar, aRange:
			continue
		}
		keep = append(keep, x)
	}
	if len(keep) == 0 {
		return nil
	}
	return p.step(keep, c, false)
}

// netDriveStarts returns, for each drive letter the pattern can read from
// the states set, the net directory of the drive root and the states after
// the letter and its colon: C: at the start of a reading names /C:.
func (p *netPattern) netDriveStarts(set []int32) (dirs []string, sets [][]int32) {
	if !netWindows {
		return nil, nil
	}
	for c := byte('A'); c <= 'Z'; c++ {
		var after []int32
		for _, l := range []byte{c, c - 'A' + 'a'} {
			s := p.stepWritten(set, l)
			if len(s) == 0 {
				continue
			}
			if s = p.stepWritten(s, ':'); len(s) > 0 {
				after = append(after, s...)
			}
		}
		if len(after) > 0 {
			dirs = append(dirs, "/"+string(c)+":")
			sets = append(sets, p.closureOf(after))
		}
	}
	return dirs, sets
}
