package engine

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
)

// The file lookups of the protect checks go through this file. A path at
// or under a FUSE or network mount (netRemoteMounts) is not looked into: a
// call there can wait on another process or host without end. Before a
// lookup, fsChain follows the path one part at a time, with the links in
// it, and stops with errRemoteMount at the first part that is on such a
// mount. So a link that points into a mount is not followed either.
//
// The sys* functions are the only places that call the system. Tests set
// fsTrace to see every path that is looked up.
//
// A process that makes one decision and exits (tg hook) turns on
// RememberFileLookups: each sys* answer is then kept and given again for the
// same path, so the write floor, the read floor and every policy rule that
// resolves the same protected prefixes and their parent directories ask the
// system once. The answers live in this process only. With it off, a call
// scope keeps the answers for one decision (protect_net_scope.go).

// errRemoteMount is the error of a lookup that would reach a FUSE or
// network mount.
var errRemoteMount = errors.New("on a network or FUSE file system")

// fsTrace, when set, is called with each path before the system is asked
// about it. Only tests set it.
var fsTrace func(op, p string)

// fsLookups holds the remembered answers while RememberFileLookups is on,
// and those of the open call scopes while it is off (scope). The mutex guards the maps: a check that runs past its time budget goes on
// in its own goroutine while the caller moves on.
var fsLookups struct {
	sync.Mutex
	on      bool
	answers map[fsQuestion]fsAnswer
	// chains holds the results of fsChain. With the answers of the system
	// kept, a walk of the same path gives the same result each time, and
	// the checks walk the same protected prefixes and their parents many
	// times.
	chains map[fsChainWalk]fsChainEnd
	// gen counts the times the kept answers were dropped. A lookup or walk
	// that started before a drop does not keep its result after it.
	gen uint64
	// scope holds the answers kept for the open call scopes while the
	// answers above are not kept (protect_net_scope.go). Each new scope
	// and ForgetFileLookups replace it, so a lookup that started before
	// keeps its result only in the one it started with.
	scope *fsMemo
}

// fsMemo is the answers and walks kept for the open call scopes.
type fsMemo struct {
	answers map[fsQuestion]fsAnswer
	chains  map[fsChainWalk]fsChainEnd
}

func newFSMemo() *fsMemo {
	return &fsMemo{answers: map[fsQuestion]fsAnswer{}, chains: map[fsChainWalk]fsChainEnd{}}
}

// fsChainWalk is one walk of fsChain: the absolute path and whether a link
// in its last part is followed.
type fsChainWalk struct {
	abs    string
	follow bool
}

// fsChainEnd is the result of one walk, its error included.
type fsChainEnd struct {
	dest string
	err  error
}

// fsQuestion is one system lookup: the operation and the path.
type fsQuestion struct {
	op, path string
}

// fsAnswer is the answer of one lookup, its error included.
type fsAnswer struct {
	info    os.FileInfo
	name    string
	entries []os.DirEntry
	// short holds the short names of a listing (sysShortNames). Callers
	// only read it.
	short map[string]string
	err   error
}

// RememberFileLookups makes the file lookups of the engine's checks give,
// for the rest of the process, the first answer the system gave for each
// path. It is for a process that makes one decision and exits: the checks of
// the decision then read one view of the file system, and the system is not
// asked again for the same path. A process that writes files it may later
// check calls ForgetFileLookups after the write.
func RememberFileLookups() {
	fsLookups.Lock()
	defer fsLookups.Unlock()
	fsLookups.on = true
	if fsLookups.answers == nil {
		fsLookups.answers = map[fsQuestion]fsAnswer{}
		fsLookups.chains = map[fsChainWalk]fsChainEnd{}
	}
}

// ForgetFileLookups drops the answers kept since RememberFileLookups, so
// the next lookup of each path asks the system again. Lookups stay
// remembered from then on. The forms of paths and the states of the network
// check that an open call scope (BeginCallScope) kept were made from the
// old answers, so they are dropped too.
func ForgetFileLookups() {
	fsLookups.Lock()
	if fsLookups.on {
		fsLookups.answers = map[fsQuestion]fsAnswer{}
		fsLookups.chains = map[fsChainWalk]fsChainEnd{}
		fsLookups.gen++
	}
	if fsLookups.scope != nil {
		fsLookups.scope = newFSMemo()
	}
	fsLookups.Unlock()
	netScope.mu.Lock()
	if netScope.m != nil {
		netScope.m = map[string]*netTemplate{}
		netScope.canon = map[string][]string{}
		netScope.gen++
	}
	netScope.mu.Unlock()
}

// stopRememberingFileLookups turns RememberFileLookups off. Only tests call
// it.
func stopRememberingFileLookups() {
	fsLookups.Lock()
	defer fsLookups.Unlock()
	fsLookups.on = false
	fsLookups.answers = nil
	fsLookups.chains = nil
	fsLookups.gen++
}

// fsAsk gives the remembered answer to q, or asks the system with look and
// remembers its answer when lookups are remembered or a call scope is open.
func fsAsk(q fsQuestion, look func() fsAnswer) fsAnswer {
	fsLookups.Lock()
	on, gen, scope := fsLookups.on, fsLookups.gen, fsLookups.scope
	a, seen := fsLookups.answers[q]
	if !on && scope != nil {
		a, seen = scope.answers[q]
	}
	fsLookups.Unlock()
	if seen {
		return a
	}
	if fsTrace != nil {
		fsTrace(q.op, q.path)
	}
	a = look()
	fsLookups.Lock()
	switch {
	case on:
		if fsLookups.on && fsLookups.gen == gen && fsLookups.answers != nil {
			if first, ok := fsLookups.answers[q]; ok {
				// Another goroutine asked first: all give its answer.
				a = first
			} else {
				fsLookups.answers[q] = a
			}
		}
	case scope != nil:
		if !fsLookups.on && fsLookups.scope == scope {
			if first, ok := scope.answers[q]; ok {
				a = first
			} else {
				scope.answers[q] = a
			}
		}
	}
	fsLookups.Unlock()
	return a
}

// fsEntries returns a copy of a remembered listing, so a caller that sorts
// or changes its slice does not change the remembered one.
func fsEntries(a fsAnswer) ([]os.DirEntry, error) {
	if a.entries == nil {
		return nil, a.err
	}
	return slices.Clone(a.entries), a.err
}

func sysLstat(p string) (os.FileInfo, error) {
	a := fsAsk(fsQuestion{"lstat", p}, func() fsAnswer {
		fi, err := os.Lstat(p)
		return fsAnswer{info: fi, err: err}
	})
	return a.info, a.err
}

func sysStat(p string) (os.FileInfo, error) {
	a := fsAsk(fsQuestion{"stat", p}, func() fsAnswer {
		fi, err := os.Stat(p)
		return fsAnswer{info: fi, err: err}
	})
	return a.info, a.err
}

func sysReadlink(p string) (string, error) {
	a := fsAsk(fsQuestion{"readlink", p}, func() fsAnswer {
		name, err := os.Readlink(p)
		return fsAnswer{name: name, err: err}
	})
	return a.name, a.err
}

// sysReadDir is os.ReadDir: the listing sorted by name.
func sysReadDir(p string) ([]os.DirEntry, error) {
	return fsEntries(fsAsk(fsQuestion{"readdir", p}, func() fsAnswer {
		entries, err := os.ReadDir(p)
		return fsAnswer{entries: entries, err: err}
	}))
}

// sysListDir is the whole listing of a directory in the order the system
// gives it, as (*os.File).ReadDir(-1) returns it: with the entries read
// before an error. The error of opening the directory is returned with no
// entries.
func sysListDir(p string) ([]os.DirEntry, error) {
	return fsEntries(fsAsk(fsQuestion{"open", p}, func() fsAnswer {
		fh, err := os.Open(p)
		if err != nil {
			return fsAnswer{err: err}
		}
		entries, err := fh.ReadDir(-1)
		fh.Close()
		return fsAnswer{entries: entries, err: err}
	}))
}

// sysShortNames is netShortNames: the short 8.3 names of the entries of a
// directory on Windows. A check that lists the same directory again gets
// the kept answer, as for the listing itself.
func sysShortNames(dir string) map[string]string {
	return fsAsk(fsQuestion{"findfirst", dir}, func() fsAnswer {
		return fsAnswer{short: netShortNames(dir)}
	}).short
}

// sysLongName is netLongName: the long name of a short 8.3 name on Windows.
func sysLongName(p string) string {
	return fsAsk(fsQuestion{"longname", p}, func() fsAnswer {
		return fsAnswer{name: netLongName(p)}
	}).name
}

func sysEvalSymlinks(p string) (string, error) {
	a := fsAsk(fsQuestion{"evalsymlinks", p}, func() fsAnswer {
		name, err := filepath.EvalSymlinks(p)
		return fsAnswer{name: name, err: err}
	})
	return a.name, a.err
}

// onRemoteMount reports whether p, or a link in it, reaches a network or
// FUSE mount. A check that would read a file there counts the file as one
// it cannot read: the system is not asked about such a path.
func onRemoteMount(p string) bool {
	if !fsGuarded() {
		return false
	}
	_, err := fsChain(p, true)
	return errors.Is(err, errRemoteMount)
}

// fsGuarded reports whether lookups must follow paths part by part: there
// is a remote mount, or the system is Windows, where every UNC path is
// remote and a link can point to one.
func fsGuarded() bool {
	netRemoteOnce.Do(loadRemoteMounts)
	return netWindows || len(netRemoteMounts) > 0
}

// fsRemote reports whether a path of the system is at or under a remote
// mount.
func fsRemote(p string) bool {
	return remote(strings.TrimRight(netInternal(filepath.ToSlash(p)), "/"))
}

// fsMaxLinks is the number of links fsChain follows before it gives up, as
// the kernel does.
const fsMaxLinks = 255

var errTooManyLinks = errors.New("too many links")

// fsChain follows the absolute form of p one part at a time, with the
// links in it, and returns the physical path. It returns errRemoteMount
// when a part is on a remote mount, before the system is asked about that
// part. When follow is false, a link in the last part is not followed.
func fsChain(p string, follow bool) (string, error) {
	abs := p
	if !filepath.IsAbs(abs) {
		wd, err := fsGetwd()
		if err != nil {
			return "", err
		}
		abs = filepath.Join(wd, p)
	}
	w := fsChainWalk{abs: abs, follow: follow}
	fsLookups.Lock()
	on, gen, scope := fsLookups.on, fsLookups.gen, fsLookups.scope
	end, seen := fsLookups.chains[w]
	if !on && scope != nil {
		end, seen = scope.chains[w]
	}
	fsLookups.Unlock()
	if seen {
		return end.dest, end.err
	}
	end.dest, end.err = fsWalk(abs, follow)
	fsLookups.Lock()
	switch {
	case on:
		if fsLookups.on && fsLookups.gen == gen && fsLookups.chains != nil {
			if first, ok := fsLookups.chains[w]; ok {
				end = first
			} else {
				fsLookups.chains[w] = end
			}
		}
	case scope != nil:
		if !fsLookups.on && fsLookups.scope == scope {
			if first, ok := scope.chains[w]; ok {
				end = first
			} else {
				scope.chains[w] = end
			}
		}
	}
	fsLookups.Unlock()
	return end.dest, end.err
}

// fsWalk is fsChain for an absolute path.
func fsWalk(abs string, follow bool) (string, error) {
	sep := string(filepath.Separator)
	vol := filepath.VolumeName(abs)
	if fsRemote(vol + sep) {
		return "", errRemoteMount
	}
	rest := abs[len(vol):]
	dest := vol + sep
	links := 0
	for rest != "" {
		var part string
		i := strings.IndexAny(rest, `/`+sep)
		if i < 0 {
			part, rest = rest, ""
		} else {
			part, rest = rest[:i], rest[i+1:]
		}
		switch part {
		case "", ".":
			continue
		case "..":
			dest = filepath.Dir(dest)
			continue
		}
		next := filepath.Join(dest, part)
		if fsRemote(next) {
			return "", errRemoteMount
		}
		if !follow && strings.Trim(rest, `/`+sep) == "" {
			return next, nil
		}
		fi, err := sysLstat(next)
		if err != nil {
			return "", err
		}
		target := ""
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			if target, err = sysReadlink(next); err != nil {
				return "", err
			}
		case netWindows && fi.Mode()&os.ModeIrregular != 0:
			// A junction or a mount point: a reparse point that names
			// a place.
			target, _ = sysReadlink(next)
		}
		if target == "" {
			dest = next
			continue
		}
		if links++; links > fsMaxLinks {
			return "", errTooManyLinks
		}
		if v := filepath.VolumeName(target); v != "" || strings.HasPrefix(target, sep) || strings.HasPrefix(target, "/") {
			if v == "" {
				v = vol
			} else {
				vol = v
			}
			if fsRemote(v + sep) {
				return "", errRemoteMount
			}
			dest = v + sep
			target = target[len(filepath.VolumeName(target)):]
		}
		rest = target + sep + rest
	}
	return dest, nil
}

// fsGetwd is os.Getwd that does not reach a remote mount. os.Getwd looks
// up "." and $PWD; when the working directory is on a remote mount, it asks
// the system only for the name.
func fsGetwd() (string, error) {
	if !fsGuarded() || runtime.GOOS == "windows" {
		return os.Getwd()
	}
	wd, err := syscall.Getwd()
	if err != nil || fsRemote(wd) {
		return wd, err
	}
	pwd := os.Getenv("PWD")
	if filepath.IsAbs(pwd) {
		if _, err := fsChain(pwd, true); err != nil {
			return wd, nil
		}
	}
	// os.Getwd looks up "." and $PWD, both now known to be off the
	// remote mounts.
	if fsTrace != nil {
		fsTrace("stat", wd)
		if filepath.IsAbs(pwd) {
			fsTrace("stat", pwd)
		}
	}
	return os.Getwd()
}

// fsEvalSymlinks is filepath.EvalSymlinks that does not reach a remote
// mount.
func fsEvalSymlinks(p string) (string, error) {
	if !fsGuarded() {
		return sysEvalSymlinks(p)
	}
	r, err := fsChain(p, true)
	if err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" && filepath.IsAbs(p) {
		return r, nil
	}
	// Every part is now known to be off the remote mounts. On Windows the
	// system call also gives the long names and the case of the parts.
	return sysEvalSymlinks(p)
}

// fsParentsOK follows the parent directory of p and reports whether p
// can be looked up without reaching a remote mount.
func fsParentsOK(p string) error {
	if !fsGuarded() {
		return nil
	}
	_, err := fsChain(p, false)
	return err
}

// fsLstat is os.Lstat that does not reach a remote mount.
func fsLstat(p string) (os.FileInfo, error) {
	if err := fsParentsOK(p); err != nil {
		return nil, err
	}
	return sysLstat(p)
}

// fsReadlink is os.Readlink that does not reach a remote mount.
func fsReadlink(p string) (string, error) {
	if err := fsParentsOK(p); err != nil {
		return "", err
	}
	return sysReadlink(p)
}

// fsStat is os.Stat that does not reach a remote mount.
func fsStat(p string) (os.FileInfo, error) {
	if fsGuarded() {
		if _, err := fsChain(p, true); err != nil {
			return nil, err
		}
	}
	return sysStat(p)
}

// fsReadDir is os.ReadDir that does not reach a remote mount.
func fsReadDir(p string) ([]os.DirEntry, error) {
	if fsGuarded() {
		if _, err := fsChain(p, true); err != nil {
			return nil, err
		}
	}
	return sysReadDir(p)
}

// fsGlob is filepath.Glob that does not reach a remote mount. It is the
// code of filepath.Glob with its lookups replaced; a directory on a remote
// mount is read as one that cannot be opened.
func fsGlob(pattern string) ([]string, error) {
	return fsGlobDepth(pattern, 0)
}

func fsGlobDepth(pattern string, depth int) (matches []string, err error) {
	if depth == 10000 {
		return nil, filepath.ErrBadPattern
	}
	if _, err := filepath.Match(pattern, ""); err != nil {
		return nil, err
	}
	if !fsHasMeta(pattern) {
		if _, err = fsLstat(pattern); err != nil {
			return nil, nil
		}
		return []string{pattern}, nil
	}
	dir, file := filepath.Split(pattern)
	volumeLen := 0
	if runtime.GOOS == "windows" {
		volumeLen, dir = fsCleanGlobPathWindows(dir)
	} else {
		dir = fsCleanGlobPath(dir)
	}
	if !fsHasMeta(dir[volumeLen:]) {
		return fsGlobDir(dir, file, nil)
	}
	if dir == pattern {
		return nil, filepath.ErrBadPattern
	}
	m, err := fsGlobDepth(dir, depth+1)
	if err != nil {
		return nil, err
	}
	for _, d := range m {
		if matches, err = fsGlobDir(d, file, matches); err != nil {
			return matches, err
		}
	}
	return matches, nil
}

func fsCleanGlobPath(path string) string {
	switch path {
	case "":
		return "."
	case string(filepath.Separator):
		return path
	default:
		return path[:len(path)-1]
	}
}

func fsCleanGlobPathWindows(path string) (int, string) {
	vollen := len(filepath.VolumeName(path))
	switch {
	case path == "":
		return 0, "."
	case vollen+1 == len(path) && os.IsPathSeparator(path[len(path)-1]):
		return vollen + 1, path
	case vollen == len(path) && len(path) == 2:
		return vollen, path + "."
	default:
		if vollen >= len(path) {
			vollen = len(path) - 1
		}
		return vollen, path[:len(path)-1]
	}
}

func fsGlobDir(dir, pattern string, matches []string) ([]string, error) {
	fi, err := fsStat(dir)
	if err != nil || !fi.IsDir() {
		return matches, nil
	}
	list, err := sysReadDir(dir)
	if err != nil && len(list) == 0 {
		return matches, nil
	}
	names := make([]string, 0, len(list))
	for _, e := range list {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	for _, n := range names {
		ok, err := filepath.Match(pattern, n)
		if err != nil {
			return matches, err
		}
		if ok {
			matches = append(matches, filepath.Join(dir, n))
		}
	}
	return matches, nil
}

func fsHasMeta(path string) bool {
	magic := `*?[`
	if runtime.GOOS != "windows" {
		magic = `*?[\`
	}
	return strings.ContainsAny(path, magic)
}
