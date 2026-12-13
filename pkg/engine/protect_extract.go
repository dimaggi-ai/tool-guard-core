package engine

import (
	"os"
	"path/filepath"
	"strings"
)

// This file holds the protected-path check of programs that write files
// below a directory operand they are given, or below the working directory,
// with names the command text does not show: an archive extracted with tar,
// unzip or 7z, an rsync destination, a patch applied with patch or git, and
// git commands that rewrite the files of a work tree. Such a command changes
// a protected file without naming it when the directory is the protected
// path or a directory above it: `tar -xf x.tar -C ~` can write
// ~/.claude/settings.json.

// treeWriteTouchesProtected reports a command of prog that writes below a
// directory that is a protected path, lies inside one, or is a directory
// above one. args are the words after the program as written; a relative
// directory is read under base ("" is the directory of this process). A
// directory word the check cannot read (an expansion) is a hit.
func treeWriteTouchesProtected(prog string, args []shellToken, base string, prefixes []string, env treeEnv) (bool, string) {
	var dirs []shellToken
	switch prog {
	case "tar", "gtar", "bsdtar":
		dirs = tarExtractDirs(args)
	case "unzip":
		dirs = unzipExtractDirs(args)
	case "7z", "7za", "7zr":
		dirs = sevenZipExtractDirs(args)
	case "rsync":
		return rsyncTouchesProtected(args, base, prefixes)
	case "patch":
		return patchTouchesProtected(args, base, prefixes)
	case "git":
		return gitTreeWriteTouchesProtected(args, base, prefixes, env.gitDir)
	case "cp":
		return cpNewTreeTouchesProtected(args, base, prefixes)
	case "curl", "wget":
		return downloadTouchesProtected(prog, args, base, prefixes, env.download)
	default:
		return false, ""
	}
	for _, d := range dirs {
		if hit, target := treeDirTouchesProtected(d, base, prefixes); hit {
			return true, target
		}
	}
	return false, ""
}

// leadingCdDir returns the directory the commands after the first one run
// in, when the command text starts with `cd DIR` and DIR is a literal
// absolute path. The other checks read a relative path under every
// directory the command names and under the directory of the tool call,
// in no order. For a program that writes below its working directory that
// reading denies `cd ~/project && git checkout .` whenever the tool call
// starts in a directory above a protected path, so here the order is
// followed, in the one form where it is certain:
//   - the cd is the first command, outside any group, and runs in this
//     shell: it is not in a pipeline (cd DIR | cmd) and the text runs
//     nothing in the background (cd DIR && a & cmd runs cmd where the
//     call starts);
//   - no other word of the text can change the directory: no word holds
//     cd, pushd or popd (also as eval text, an alias or a default value,
//     ${C:-cd}), no word is eval or alias, and no program name is an
//     expansion;
//   - DIR is a directory that can be entered now, or every command is
//     joined with &&, so that nothing runs when the cd fails. A directory
//     that exists but cannot be entered (cd /root; cmd) runs cmd where the
//     call starts.
func leadingCdDir(toks []shellToken) (string, bool) {
	if len(toks) < 3 || toks[0].kind != tokWord || toks[1].kind != tokWord || toks[2].kind != tokSep {
		return "", false
	}
	cd, dir := toks[0], toks[1]
	if cd.unresolved || cd.value != "cd" || cd.raw != "cd" || dir.unresolved || !rootedWord(dir.value) || strings.ContainsAny(dir.value, "*?[{") {
		return "", false
	}
	switch toks[2].value {
	case "|", "|&", "&":
		return "", false
	}
	allAnd := true
	for _, t := range toks[2:] {
		switch t.kind {
		case tokSep:
			if t.value == "&" {
				return "", false
			}
			if t.value != "&&" {
				allAnd = false
			}
		case tokWord:
			if cdWordRe.MatchString(t.value) || cdWordRe.MatchString(t.raw) {
				return "", false
			}
			switch filepath.Base(t.value) {
			case "eval", "alias":
				return "", false
			}
		}
	}
	for _, seg := range splitShellSegments(toks)[1:] {
		if words := stripCommandPrefix(commandWords(seg)); len(words) > 0 && words[0].unresolved {
			return "", false
		}
	}
	// A stat of DIR/. needs the right to enter DIR, as cd does.
	if fi, err := fsStat(strings.TrimRight(dir.value, "/") + "/."); err == nil && fi.IsDir() {
		return filepath.Clean(dir.value), true
	}
	if allAnd {
		return filepath.Clean(dir.value), true
	}
	return "", false
}

// cdWordRe matches cd, pushd or popd as a word of a text: a command name, the
// text of eval, the value of an alias or a default value.
var cdWordRe = lazyRegexp(`(^|[^A-Za-z0-9_-])(cd|pushd|popd)([^A-Za-z0-9_-]|$)`)

// treeWriteProgs are the programs treeWriteTouchesProtected reads.
var treeWriteProgs = map[string]bool{
	"tar": true, "gtar": true, "bsdtar": true, "unzip": true, "7z": true, "7za": true, "7zr": true,
	"rsync": true, "patch": true, "git": true, "cp": true, "curl": true, "wget": true,
}

// wrapperChdir returns the directory that a wrapper before the program of a
// command runs it in: env -C DIR, env --chdir=DIR, sudo -D DIR, sudo
// --chdir=DIR. pre are the words before the program. A relative DIR is read
// under the one before it. sudo -R (a new root) is a directory the check
// cannot read, and so is returned as an unresolved word.
func wrapperChdir(pre []shellToken) (shellToken, bool) {
	var dir shellToken
	found := false
	set := func(d shellToken) {
		if found && !d.unresolved && !dir.unresolved && !rootedWord(d.value) && !strings.HasPrefix(d.value, "~") {
			d = plainWord(strings.TrimRight(dir.value, "/") + "/" + d.value)
		}
		dir, found = d, true
	}
	prog := ""
	for i := 0; i < len(pre); i++ {
		w := pre[i]
		v := w.value
		if !strings.HasPrefix(v, "-") || w.unresolved && !strings.HasPrefix(w.raw, "-") {
			if b := filepath.Base(v); shellWrapperProgs[b] {
				prog = b
			}
			continue
		}
		letter := ""
		switch prog {
		case "env":
			letter = "C"
		case "sudo":
			letter = "D"
			if v == "-R" || v == "--chroot" || strings.HasPrefix(v, "--chroot=") {
				set(shellToken{kind: tokWord, raw: w.raw, unresolved: true})
				continue
			}
		default:
			continue
		}
		switch {
		case v == "-"+letter || v == "--chdir":
			if i+1 < len(pre) {
				i++
				set(pre[i])
			}
		case strings.HasPrefix(v, "--chdir="):
			val := v[len("--chdir="):]
			set(shellToken{kind: tokWord, value: val, raw: w.raw, marked: val, unresolved: w.unresolved})
		case strings.HasPrefix(v, "-"+letter) && !strings.HasPrefix(v, "--"):
			val := v[2:]
			set(shellToken{kind: tokWord, value: val, raw: w.raw, marked: val, unresolved: w.unresolved})
		}
	}
	return dir, found
}

// chdirTreeWriteTouchesProtected checks a tree-writing program that a wrapper
// runs in the directory dir (wrapperChdir). base is the directory a relative
// dir is read under. A dir the check cannot read is a hit when the program
// writes below any directory.
func chdirTreeWriteTouchesProtected(prog string, args []shellToken, dir shellToken, base string, prefixes []string, env treeEnv) (bool, string) {
	if !treeWriteProgs[prog] {
		return false, ""
	}
	if dir.unresolved {
		if prog == "git" {
			// git reads an unknown -C as a directory it cannot read.
			return gitTreeWriteTouchesProtected(append([]shellToken{plainWord("-C"), dir}, args...), base, prefixes, env.gitDir)
		}
		// With every path protected, a hit means the program writes.
		if hit, _ := treeWriteTouchesProtected(prog, args, "/", []string{"/"}, env); hit {
			return true, shortRaw(dir.raw)
		}
		return false, ""
	}
	return treeWriteTouchesProtected(prog, args, atBase(dir, base), prefixes, env)
}

// findExecTreeWriteTouchesProtected checks a tree-writing program that find
// runs with -exec or -ok (in the directory find runs in, base) or with
// -execdir or -okdir (in the directory of each file it finds: a starting
// directory, the directory above it, or any directory below it, so every
// protected path below a starting directory too). A "{}" in the words of the
// program is read as each starting directory.
func findExecTreeWriteTouchesProtected(args []shellToken, base string, prefixes []string, env treeEnv) (bool, string) {
	var roots []shellToken
	j := 0
	for j < len(args) && (args[j].value == "-H" || args[j].value == "-L" || args[j].value == "-P") {
		j++
	}
	for ; j < len(args); j++ {
		v := args[j].value
		if strings.HasPrefix(v, "-") || v == "(" || v == "!" {
			break
		}
		roots = append(roots, args[j])
	}
	if len(roots) == 0 {
		roots = []shellToken{dotWord}
	}
	for i := 0; i < len(args); i++ {
		action := args[i].value
		if action != "-exec" && action != "-execdir" && action != "-ok" && action != "-okdir" {
			continue
		}
		end := i + 1
		for end < len(args) && args[end].value != ";" && args[end].value != "+" {
			end++
		}
		inner := stripCommandPrefix(args[i+1 : end])
		i = end
		if len(inner) == 0 || inner[0].unresolved {
			continue
		}
		prog := filepath.Base(inner[0].value)
		if !treeWriteProgs[prog] {
			continue
		}
		for _, r := range roots {
			// The words of the program with "{}" read as this root.
			words := make([]shellToken, 0, len(inner)-1)
			for _, w := range inner[1:] {
				if strings.Contains(w.value, "{}") {
					if r.unresolved {
						w = shellToken{kind: tokWord, raw: w.raw, unresolved: true}
					} else {
						nv := strings.ReplaceAll(w.value, "{}", r.value)
						w = shellToken{kind: tokWord, value: nv, raw: nv, marked: nv}
					}
				}
				words = append(words, w)
			}
			var dirs []string
			switch {
			case action == "-exec" || action == "-ok":
				dirs = []string{base}
			case r.unresolved:
				dirs = append(dirs, prefixes...)
			default:
				rv := atBase(r, base)
				dirs = append(dirs, rv, strings.TrimRight(rv, "/")+"/..")
				for _, cand := range literalPathCandidates(rv) {
					for _, p := range prefixes {
						if cand == p || isProperAncestor(cand, p) {
							dirs = append(dirs, p)
						}
					}
				}
			}
			for _, d := range dirs {
				if hit, target := treeWriteTouchesProtected(prog, words, d, prefixes, env); hit {
					return true, target
				}
			}
		}
	}
	return false, ""
}

// dotWord is the word "." (the working directory).
var dotWord = shellToken{kind: tokWord, value: ".", raw: ".", marked: "."}

// plainWord is a word with the value v and no expansion.
func plainWord(v string) shellToken {
	return shellToken{kind: tokWord, value: v, raw: v, marked: v}
}

// atBase returns the value of w read under base.
func atBase(w shellToken, base string) string {
	if strings.HasPrefix(w.value, "-") {
		// rebaseWord leaves a word with a leading "-" alone; the value of
		// an option is a path here.
		return rebaseWord(plainWord("./"+w.value), base).value
	}
	return rebaseWord(plainWord(w.value), base).value
}

// treeDirTouchesProtected reports a directory a command writes below: the
// protected path itself, a directory inside one, or a directory above one.
func treeDirTouchesProtected(d shellToken, base string, prefixes []string) (bool, string) {
	if d.unresolved {
		return true, shortRaw(d.raw)
	}
	v := atBase(d, base)
	if v == "" {
		return false, ""
	}
	if hit, target := matchLiteralPath(v, prefixes); hit {
		return true, target
	}
	if hit, target := aboveProtected(v, prefixes); hit {
		return true, target
	}
	if strings.ContainsAny(v, "*?[") {
		if hit, target := globTouchesProtected(v, true, prefixes); hit {
			return true, target
		}
	}
	return false, ""
}

// fileWriteTouchesProtected reports a file a command writes: a protected
// path or a file inside one.
func fileWriteTouchesProtected(f shellToken, base string, prefixes []string) (bool, string) {
	if f.unresolved {
		return true, shortRaw(f.raw)
	}
	v := atBase(f, base)
	if v == "" || v == "-" {
		return false, ""
	}
	return matchLiteralPath(v, prefixes)
}

// optValue reads the option at args[i] when it is one of the long options
// in long (written --name=VALUE or --name VALUE, or as an unambiguous prefix
// of at least min letters). It returns the value, the index of the last word
// the option used, and ok.
func longOptValue(args []shellToken, i int, name string, min int) (shellToken, int, bool) {
	v := args[i].value
	if !strings.HasPrefix(v, "--") {
		return shellToken{}, i, false
	}
	n, val, hasVal := strings.Cut(v[2:], "=")
	if len(n) < min || !strings.HasPrefix(name, n) {
		return shellToken{}, i, false
	}
	if hasVal {
		return shellToken{kind: tokWord, value: val, raw: args[i].raw, marked: val, unresolved: args[i].unresolved}, i, true
	}
	if i+1 < len(args) {
		return args[i+1], i + 1, true
	}
	return shellToken{}, i, false
}

// shortCluster reads a cluster of short options at args[i] ("-xzf"). For
// each letter in withArg the rest of the cluster, or else the next word, is
// its value. It calls see for each letter with its value (an empty token for
// a letter without one) and returns the index of the last word used.
func shortCluster(args []shellToken, i int, withArg string, see func(letter byte, val shellToken)) int {
	v := args[i].value
	for k := 1; k < len(v); k++ {
		c := v[k]
		if !strings.ContainsRune(withArg, rune(c)) {
			see(c, shellToken{})
			continue
		}
		if k+1 < len(v) {
			rest := v[k+1:]
			see(c, shellToken{kind: tokWord, value: rest, raw: args[i].raw, marked: rest, unresolved: args[i].unresolved})
			return i
		}
		if i+1 < len(args) {
			see(c, args[i+1])
			return i + 1
		}
		see(c, shellToken{})
		return i
	}
	return i
}

// tarExtractDirs returns the directories a tar call extracts into: each -C
// or --directory value, or the working directory. It returns nil when the
// call does not extract. An extraction with -P (--absolute-names) writes
// where the archive says, so it returns the word "/" in that case.
func tarExtractDirs(args []shellToken) []shellToken {
	const withArg = "fCbTXKNVgFLHI"
	extract, absolute, toStdout := false, false, false
	var dirs []shellToken
	see := func(c byte, val shellToken) {
		switch c {
		case 'x':
			extract = true
		case 'O':
			toStdout = true
		case 'P':
			absolute = true
		case 'C':
			if val.value != "" || val.unresolved {
				dirs = append(dirs, val)
			}
		}
	}
	for i := 0; i < len(args); i++ {
		w := args[i]
		v := w.value
		switch {
		case w.unresolved && i == 0:
			// The mode cannot be read; read it as an extraction.
			extract = true
		case v == "--":
			i = len(args)
		case i == 0 && v != "" && v[0] != '-':
			// Old style: "xf a.tar". Each letter that takes a value
			// takes the next word.
			next := 1
			for k := 0; k < len(v); k++ {
				c := v[k]
				var val shellToken
				if strings.ContainsRune(withArg, rune(c)) && next < len(args) {
					val = args[next]
					next++
				}
				see(c, val)
			}
			i = next - 1
		case strings.HasPrefix(v, "--"):
			if d, last, ok := longOptValue(args, i, "directory", 3); ok {
				dirs = append(dirs, d)
				i = last
				continue
			}
			name, _, _ := strings.Cut(v[2:], "=")
			switch {
			case len(name) >= 3 && strings.HasPrefix("extract", name), name == "get":
				extract = true
			case len(name) >= 3 && strings.HasPrefix("absolute-names", name):
				absolute = true
			case len(name) >= 4 && strings.HasPrefix("to-stdout", name):
				toStdout = true
			}
		case len(v) > 1 && v[0] == '-':
			i = shortCluster(args, i, withArg, see)
		}
	}
	if !extract || toStdout {
		// -O writes the files to standard output, not to disk.
		return nil
	}
	if absolute {
		root := plainWord("/")
		// Windows has no one directory above every path: each drive has
		// its own root. The place is then a word the check cannot read.
		root.unresolved = netWindows
		return []shellToken{root}
	}
	if len(dirs) == 0 {
		return []shellToken{dotWord}
	}
	return dirs
}

// unzipExtractDirs returns the directory an unzip call extracts into (the
// -d value, or the working directory), or nil when it only lists, tests or
// prints the archive.
func unzipExtractDirs(args []shellToken) []shellToken {
	var dirs []shellToken
	writes := true
	for i := 0; i < len(args); i++ {
		v := args[i].value
		if v == "-x" {
			// -x takes the names that follow it, up to the next option.
			for i+1 < len(args) && !strings.HasPrefix(args[i+1].value, "-") {
				i++
			}
			continue
		}
		if len(v) < 2 || v[0] != '-' {
			continue
		}
		i = shortCluster(args, i, "d", func(c byte, val shellToken) {
			switch c {
			case 'd':
				if val.value != "" || val.unresolved {
					dirs = append(dirs, val)
				}
			case 'l', 't', 'v', 'p', 'c', 'z', 'Z':
				writes = false
			}
		})
	}
	if !writes {
		return nil
	}
	if len(dirs) == 0 {
		return []shellToken{dotWord}
	}
	return dirs
}

// sevenZipExtractDirs returns the directory of a 7z x or 7z e call (the -o
// value, or the working directory), or nil for another command.
func sevenZipExtractDirs(args []shellToken) []shellToken {
	if len(args) == 0 {
		return nil
	}
	if args[0].unresolved {
		return []shellToken{args[0]}
	}
	if cmd := strings.ToLower(args[0].value); cmd != "x" && cmd != "e" {
		return nil
	}
	var dirs []shellToken
	for _, w := range args[1:] {
		if strings.HasPrefix(w.value, "-o") && len(w.value) > 2 {
			dirs = append(dirs, shellToken{kind: tokWord, value: w.value[2:], raw: w.raw, marked: w.value[2:], unresolved: w.unresolved})
		}
	}
	if len(dirs) == 0 {
		return []shellToken{dotWord}
	}
	return dirs
}

// cpNewTreeTouchesProtected checks a recursive cp whose destination does not
// exist: cp -r SRC DIR then makes DIR a copy of SRC, so every file below SRC
// lands below DIR (cp -r /tmp/x ~/new with ~/new/.claude protected). A
// destination that exists gets SRC below it under its own name, which
// directoryOperandTouchesProtected checks.
func cpNewTreeTouchesProtected(args []shellToken, base string, prefixes []string) (bool, string) {
	recursive := false
	var operands []shellToken
	var target *shellToken
	afterDashDash := false
	for i := 0; i < len(args); i++ {
		w := args[i]
		v := w.value
		if afterDashDash || v == "-" || !strings.HasPrefix(v, "-") {
			operands = append(operands, w)
			continue
		}
		if v == "--" {
			afterDashDash = true
			continue
		}
		if strings.HasPrefix(v, "--") {
			if t, last, ok := longOptValue(args, i, "target-directory", 3); ok {
				target = &t
				i = last
				continue
			}
			name, _, _ := strings.Cut(v[2:], "=")
			if name == "recursive" || name == "archive" {
				recursive = true
			}
			continue
		}
		i = shortCluster(args, i, "tS", func(c byte, val shellToken) {
			switch c {
			case 'r', 'R', 'a':
				recursive = true
			case 't':
				if val.value != "" || val.unresolved {
					t := val
					target = &t
				}
			}
		})
	}
	// -t and more than one source need a destination that exists.
	if !recursive || target != nil || len(operands) != 2 {
		return false, ""
	}
	dest := &operands[1]
	if dest.unresolved {
		return true, shortRaw(dest.raw)
	}
	v := atBase(*dest, base)
	hit, target2 := aboveProtected(v, prefixes)
	if !hit {
		return false, ""
	}
	for _, c := range literalPathCandidates(v) {
		if fi, err := fsStat(c); err == nil && fi.IsDir() {
			return false, ""
		}
	}
	return true, target2
}

// rsyncValueOpts are the long rsync options that take the next word as their
// value when written without "=".
var rsyncValueOpts = map[string]bool{
	"rsh": true, "rsync-path": true, "filter": true, "exclude": true, "include": true,
	"exclude-from": true, "include-from": true, "files-from": true, "temp-dir": true,
	"partial-dir": true, "backup-dir": true, "suffix": true, "compare-dest": true,
	"copy-dest": true, "link-dest": true, "log-file": true, "log-file-format": true,
	"out-format": true, "password-file": true, "chmod": true, "chown": true,
	"usermap": true, "groupmap": true, "timeout": true, "contimeout": true, "port": true,
	"sockopts": true, "bwlimit": true, "max-size": true, "min-size": true,
	"max-delete": true, "modify-window": true, "block-size": true, "checksum-choice": true,
	"compress-choice": true, "compress-level": true, "skip-compress": true, "info": true,
	"debug": true, "address": true, "protocol": true, "iconv": true, "outbuf": true,
	"stop-after": true, "stop-at": true, "write-batch": true, "only-write-batch": true,
	"read-batch": true, "early-input": true, "checksum-seed": true, "remote-option": true,
	"max-alloc": true, "copy-as": true,
}

// rsyncWriteFileOpts are the rsync options whose value is a file it writes.
var rsyncWriteFileOpts = map[string]bool{"log-file": true, "write-batch": true, "only-write-batch": true}

// rsyncTouchesProtected checks an rsync call: its local destination (the last
// operand) is a directory it writes below, a file it writes with
// --log-file or --write-batch, and with --remove-source-files each source it
// removes.
func rsyncTouchesProtected(args []shellToken, base string, prefixes []string) (bool, string) {
	var operands, written []shellToken
	removeSources := false
	afterDashDash := false
	for i := 0; i < len(args); i++ {
		w := args[i]
		v := w.value
		if afterDashDash || v == "-" || !strings.HasPrefix(v, "-") || w.unresolved && !strings.HasPrefix(w.raw, "-") {
			operands = append(operands, w)
			continue
		}
		if v == "--" {
			afterDashDash = true
			continue
		}
		if strings.HasPrefix(v, "--") {
			name, val, hasVal := strings.Cut(v[2:], "=")
			if name == "remove-source-files" || name == "remove-sent-files" {
				removeSources = true
			}
			if rsyncValueOpts[name] && !hasVal && i+1 < len(args) {
				i++
				if rsyncWriteFileOpts[name] {
					written = append(written, args[i])
				}
			} else if rsyncWriteFileOpts[name] && hasVal {
				written = append(written, shellToken{kind: tokWord, value: val, raw: w.raw, marked: val, unresolved: w.unresolved})
			}
			continue
		}
		// Short options that take a value: -e CMD, -f RULE, -T DIR, -B SIZE,
		// -M OPT. The value is the rest of the cluster or the next word.
		i = shortCluster(args, i, "efTBM", func(byte, shellToken) {})
	}
	for _, f := range written {
		if hit, target := fileWriteTouchesProtected(f, base, prefixes); hit {
			return true, target
		}
	}
	if len(operands) < 2 {
		return false, "" // one operand lists it
	}
	dest := operands[len(operands)-1]
	if !rsyncRemote(dest) {
		if hit, target := treeDirTouchesProtected(dest, base, prefixes); hit {
			return true, target
		}
	}
	if removeSources {
		for _, src := range operands[:len(operands)-1] {
			if rsyncRemote(src) {
				continue
			}
			if hit, target := treeDirTouchesProtected(src, base, prefixes); hit {
				return true, target
			}
		}
	}
	return false, ""
}

// rsyncRemote reports whether an rsync operand names another host: HOST:PATH,
// HOST::MODULE or rsync://HOST/. A word with a slash before the first colon
// is a local path.
func rsyncRemote(w shellToken) bool {
	if w.unresolved {
		return false
	}
	v := w.value
	if strings.HasPrefix(v, "rsync://") {
		return true
	}
	if windowsVolumeWord(v) {
		// C:/x is a local path on Windows, not the host C.
		return false
	}
	c := strings.IndexByte(v, ':')
	if c <= 0 {
		return false
	}
	return !strings.Contains(v[:c], "/")
}

// patchValueLongOpts are the long patch options that take the next word as
// their value when written without "=".
var patchValueLongOpts = map[string]bool{
	"input": true, "output": true, "strip": true, "reject-file": true, "prefix": true,
	"suffix": true, "basename-prefix": true, "ifdef": true, "fuzz": true,
	"get": true, "version-control": true, "quoting-style": true, "reject-format": true,
	"read-only": true,
}

// patchTouchesProtected checks a patch call. With a file operand patch
// changes that file; without one it changes the files the patch names, below
// the -d directory or the working directory. The -o file and the -r reject
// file are written too.
func patchTouchesProtected(args []shellToken, base string, prefixes []string) (bool, string) {
	var dirs, operands, written []shellToken
	dryRun := false
	afterDashDash := false
	for i := 0; i < len(args); i++ {
		w := args[i]
		v := w.value
		if afterDashDash || v == "-" || !strings.HasPrefix(v, "-") {
			operands = append(operands, w)
			continue
		}
		if v == "--" {
			afterDashDash = true
			continue
		}
		if strings.HasPrefix(v, "--") {
			if d, last, ok := longOptValue(args, i, "directory", 3); ok {
				dirs = append(dirs, d)
				i = last
				continue
			}
			if f, last, ok := longOptValue(args, i, "output", 3); ok {
				written = append(written, f)
				i = last
				continue
			}
			if f, last, ok := longOptValue(args, i, "reject-file", 3); ok {
				written = append(written, f)
				i = last
				continue
			}
			name, _, hasVal := strings.Cut(v[2:], "=")
			if name == "dry-run" {
				dryRun = true
			}
			if patchValueLongOpts[name] && !hasVal {
				i++
			}
			continue
		}
		i = shortCluster(args, i, "dioprBDFVYzg", func(c byte, val shellToken) {
			switch c {
			case 'd':
				if val.value != "" || val.unresolved {
					dirs = append(dirs, val)
				}
			case 'o', 'r':
				if val.value != "" || val.unresolved {
					written = append(written, val)
				}
			}
		})
	}
	if dryRun {
		return false, ""
	}
	dir := ""
	if len(dirs) > 0 {
		d := dirs[len(dirs)-1]
		if d.unresolved {
			return true, shortRaw(d.raw)
		}
		dir = atBase(d, base)
	}
	under := func(w shellToken) shellToken {
		if dir == "" || w.unresolved || rootedWord(w.value) || strings.HasPrefix(w.value, "~") {
			return w
		}
		return plainWord(strings.TrimRight(dir, "/") + "/" + w.value)
	}
	for _, f := range written {
		if hit, target := fileWriteTouchesProtected(under(f), base, prefixes); hit {
			return true, target
		}
	}
	if len(operands) > 0 {
		// The first operand is the file patch changes.
		return fileWriteTouchesProtected(under(operands[0]), base, prefixes)
	}
	d := dotWord
	if dir != "" {
		d = plainWord(dir)
	}
	return treeDirTouchesProtected(d, base, prefixes)
}

// gitValueGlobalOpts are the git options before the subcommand that take the
// next word as their value.
var gitValueGlobalOpts = map[string]bool{
	"-c": true, "--exec-path": true, "--namespace": true, "--git-dir": true,
	"--super-prefix": true, "--config-env": true, "--list-cmds": true,
}

// gitUnshadowedReaders are git commands that do not write the work tree and
// that an alias cannot replace: git ignores an alias with the name of one of
// its own commands. Deprecated commands, which newer git lets an alias
// replace, are not in the list.
var gitUnshadowedReaders = map[string]bool{
	"fetch": true, "ls-remote": true, "log": true, "show": true, "status": true,
	"diff": true, "rev-parse": true, "rev-list": true, "ls-files": true,
	"ls-tree": true, "cat-file": true, "describe": true, "branch": true,
	"tag": true, "remote": true, "push": true, "blame": true, "shortlog": true,
	"grep": true, "show-ref": true, "for-each-ref": true, "merge-base": true,
	"config": true, "version": true, "count-objects": true, "fsck": true,
	"reflog": true, "commit": true, "add": true,
}

// maxGitTopLevelWalk is the number of parent directories looked at to find
// the top of a work tree.
const maxGitTopLevelWalk = 64

// gitTreeWriteTouchesProtected checks a git command that rewrites files of
// the work tree: checkout, switch, restore, reset --hard, clean, stash,
// apply, am, merge, pull, rebase, cherry-pick and revert. A command limited
// to pathspecs is a hit when a pathspec is a protected path, inside one, or
// above one. A command that rewrites the whole tree is a hit when the top
// of the work tree is such a directory. The directory comes from -C and
// --work-tree, else the working directory.
//
// gitDir is true when the command names the repository itself (--git-dir,
// GIT_DIR, GIT_WORK_TREE). Without that, git finds the repository from a
// .git entry at or above the directory, and a command in a directory with
// no repository above it stops with an error and writes nothing.
func gitTreeWriteTouchesProtected(args []shellToken, base string, prefixes []string, gitDir bool) (bool, string) {
	dir := dotWord
	var workTree, unknownDir *shellToken
	// alias is true when the command defines an alias (-c alias.NAME=...),
	// which can make any name that is not a git command run another one.
	alias := false
	i := 0
	for ; i < len(args); i++ {
		w := args[i]
		v := w.value
		if w.unresolved && !strings.HasPrefix(w.raw, "-") {
			// The subcommand is not known: it can be one that rewrites the
			// whole tree.
			break
		}
		if !strings.HasPrefix(v, "-") {
			break
		}
		// The value of -c NAME=VALUE and --config-env NAME=ENV: an alias,
		// or core.worktree, which sets the work tree as --work-tree does.
		if (v == "-c" || v == "--config-env") && i+1 < len(args) || strings.HasPrefix(v, "--config-env=") {
			cfg := shellToken{}
			if strings.HasPrefix(v, "--config-env=") {
				cfg = shellToken{kind: tokWord, value: v[len("--config-env="):], raw: w.raw, marked: strings.TrimPrefix(w.marked, "--config-env="), unresolved: w.unresolved}
			} else {
				cfg = args[i+1]
			}
			name, val, _ := strings.Cut(cfg.marked, "=")
			name = strings.ToLower(name)
			switch {
			case strings.ContainsRune(name, shellUnresolvedMark):
				// The name of the setting is not known.
				alias = true
				unknownDir = &cfg
			case cfg.unresolved && name == "core.worktree":
				unknownDir = &cfg
			case strings.HasPrefix(name, "alias."):
				alias = true
			case name == "core.worktree":
				if v != "-c" || val == "" || !rootedWord(val) && !strings.HasPrefix(val, "~") {
					// A relative value is read under the repository,
					// and the value of --config-env is in a variable.
					unknownDir = &cfg
				} else {
					wt := plainWord(val)
					workTree = &wt
				}
			}
		}
		switch {
		case v == "-C":
			if i+1 >= len(args) {
				return false, ""
			}
			i++
			c := args[i]
			if c.unresolved {
				unknownDir = &c
				continue
			}
			if c.value == "" {
				continue
			}
			if rootedWord(c.value) || strings.HasPrefix(c.value, "~") {
				dir = c
			} else {
				dir = plainWord(strings.TrimRight(dir.value, "/") + "/" + c.value)
			}
		case v == "--work-tree" || strings.HasPrefix(v, "--work-tree="):
			wt, last, ok := longOptValue(args, i, "work-tree", len("work-tree"))
			if !ok {
				return false, ""
			}
			i = last
			if wt.unresolved {
				unknownDir = &wt
				continue
			}
			if !rootedWord(wt.value) && !strings.HasPrefix(wt.value, "~") {
				wt = plainWord(strings.TrimRight(dir.value, "/") + "/" + wt.value)
			}
			workTree = &wt
		case gitValueGlobalOpts[v]:
			if v == "--git-dir" {
				gitDir = true
			}
			i++
		case strings.HasPrefix(v, "--git-dir="):
			gitDir = true
		}
	}
	if i >= len(args) {
		return false, ""
	}
	sub := args[i].value
	rest := args[i+1:]
	whole, specs, writes := gitTreeWrite(sub, rest, atBase(dir, base))
	if !writes && (args[i].unresolved || alias && !gitUnshadowedReaders[sub]) {
		// A subcommand the check cannot read, or a name an alias can
		// turn into any other command: take it as a whole-tree write.
		whole, specs, writes = true, nil, true
	}
	if !writes {
		return false, ""
	}
	if unknownDir != nil {
		// A command that writes, in a directory the check cannot read.
		return true, shortRaw(unknownDir.raw)
	}
	top := dir
	if workTree != nil {
		top = *workTree
	} else {
		found, none := gitTopLevel(dir, base)
		if none && !gitDir {
			return false, ""
		}
		if sub != "clean" {
			top = found
		}
	}
	for _, s := range specs {
		if s.unresolved {
			// Git refuses a pathspec outside the work tree, so a pathspec
			// the check cannot read names files of this work tree only.
			whole = true
			continue
		}
		if strings.ContainsAny(s.value, "*?[") || strings.HasPrefix(s.value, ":") {
			// A pattern or a magic pathspec matches in every directory.
			whole = true
			continue
		}
		p := s
		if !rootedWord(s.value) {
			p = plainWord(strings.TrimRight(dir.value, "/") + "/" + s.value)
		}
		if hit, target := treeDirTouchesProtected(p, base, prefixes); hit {
			return true, target
		}
		if workTree != nil && !rootedWord(s.value) {
			// Git reads a relative pathspec under the work tree when the
			// directory is outside it.
			p = plainWord(strings.TrimRight(workTree.value, "/") + "/" + s.value)
			if hit, target := treeDirTouchesProtected(p, base, prefixes); hit {
				return true, target
			}
		}
	}
	if !whole {
		return false, ""
	}
	return treeDirTouchesProtected(top, base, prefixes)
}

// gitTopLevel returns the nearest directory at or above dir that holds a
// .git entry, or dir when there is none. none is true only when every
// directory up to the root was read and none holds a .git entry: an error
// other than "does not exist", or a walk that ends before the root, leaves
// it false.
func gitTopLevel(dir shellToken, base string) (top shellToken, none bool) {
	cands := literalPathCandidates(atBase(dir, base))
	if len(cands) == 0 {
		return dir, false
	}
	d := cands[0]
	if !filepath.IsAbs(d) {
		return dir, false
	}
	// Git walks up from the real directory, not from the name of a link.
	if r, err := fsEvalSymlinks(d); err == nil && filepath.IsAbs(r) {
		d = r
	}
	for n := 0; n < maxGitTopLevelWalk; n++ {
		_, err := fsStat(filepath.Join(d, ".git"))
		if err == nil {
			return plainWord(d), false
		}
		if !os.IsNotExist(err) {
			return dir, false
		}
		parent := filepath.Dir(d)
		if parent == d {
			return dir, true
		}
		d = parent
	}
	return dir, false
}

// namesGitDirEnv reports a word of the command that sets the repository or
// the work tree of git through the environment (GIT_DIR=..., env
// GIT_WORK_TREE=..., export GIT_DIR).
// treeEnv is what the rest of the command text tells a tree write check:
// whether it sets GIT_DIR or GIT_WORK_TREE, and the words that can set
// or create the config files of curl and wget.
type treeEnv struct {
	gitDir   bool
	download downloadEnv
}

// treeEnvOf returns the treeEnv of a command text.
func treeEnvOf(toks []shellToken) treeEnv {
	return treeEnv{gitDir: namesGitDirEnv(toks), download: downloadEnvOf(toks)}
}

func namesGitDirEnv(toks []shellToken) bool {
	for _, t := range toks {
		if t.kind != tokWord {
			continue
		}
		if strings.Contains(t.raw, "GIT_DIR") || strings.Contains(t.raw, "GIT_WORK_TREE") {
			return true
		}
	}
	return false
}

// gitTreeWrite reads the words after a git subcommand. writes is false when
// the command changes no file of the work tree. specs are the pathspecs a
// command is limited to; whole is true when it rewrites the whole tree.
func gitTreeWrite(sub string, args []shellToken, dir string) (whole bool, specs []shellToken, writes bool) {
	var opts []string
	var operands []shellToken
	dashDash := -1
	for _, w := range args {
		if dashDash < 0 && w.value == "--" && !w.unresolved {
			dashDash = len(operands)
			continue
		}
		if dashDash < 0 && strings.HasPrefix(w.value, "-") && len(w.value) > 1 {
			opts = append(opts, w.value)
			continue
		}
		operands = append(operands, w)
	}
	has := func(names ...string) bool {
		for _, o := range opts {
			n, _, _ := strings.Cut(o, "=")
			for _, name := range names {
				if n == name {
					return true
				}
			}
		}
		return false
	}
	// valueOf drops the operand that is the value of an option written
	// without "=" (git checkout -b NAME, git restore -s REF).
	dropValues := func(names ...string) []shellToken {
		out := operands
		n := 0
		for _, o := range opts {
			for _, name := range names {
				if o == name {
					n++
				}
			}
		}
		if n > len(out) {
			n = len(out)
		}
		return out[n:]
	}
	switch sub {
	case "checkout", "switch":
		if has("-p", "--patch") || has("--pathspec-from-file") {
			return true, nil, true
		}
		ops := dropValues("-b", "-B", "--orphan", "-c", "-C", "--create", "--force-create", "--conflict")
		if dashDash >= 0 {
			// Before "--" is the tree-ish, after it the pathspecs.
			n := len(operands) - dashDash
			if n > len(ops) {
				n = len(ops)
			}
			return false, ops[len(ops)-n:], true
		}
		newBranch := has("-b", "-B", "--orphan", "-c", "-C", "--create", "--force-create")
		switch {
		case len(ops) == 0 && !has("-f", "--force", "-m", "--merge", "--discard-changes"):
			// A new branch at HEAD, or no change.
			return false, nil, newBranch && len(ops) > 0
		case len(ops) == 0:
			return true, nil, true
		}
		if sub == "checkout" && !newBranch && gitOperandsArePaths(ops, dir) {
			return false, ops, true
		}
		return true, nil, true
	case "restore":
		if has("--pathspec-from-file") {
			return true, nil, true
		}
		if has("-S", "--staged") && !has("-W", "--worktree") {
			return false, nil, false
		}
		return false, dropValues("-s", "--source"), true
	case "reset":
		if has("--hard", "--merge", "--keep") {
			return true, nil, true
		}
		return false, nil, false
	case "clean":
		return gitCleanWrite(args)
	case "stash":
		if len(operands) > 0 {
			switch operands[0].value {
			case "list", "show", "drop", "clear", "create", "store":
				return false, nil, false
			}
		}
		return true, nil, true
	case "apply":
		if has("--cached") || (has("--check", "--stat", "--numstat", "--summary") && !has("--apply")) {
			return false, nil, false
		}
		return true, nil, true
	case "am", "merge", "pull", "rebase", "cherry-pick", "revert", "mergetool", "filter-branch":
		return true, nil, true
	case "read-tree":
		return has("-u"), nil, has("-u")
	case "checkout-index":
		if has("-a", "--all", "--stdin", "--prefix") || len(operands) == 0 {
			return true, nil, true
		}
		return false, operands, true
	}
	// Subcommands that write the tree in all forms but a few that only read.
	first := ""
	if len(operands) > 0 {
		first = operands[0].value
		if operands[0].unresolved {
			// A subcommand of these that the check cannot read.
			first = "\x00"
		}
	}
	switch sub {
	case "sparse-checkout":
		return first != "list", nil, first != "list"
	case "bisect":
		switch first {
		case "log", "visualize", "view", "terms", "help":
			return false, nil, false
		}
		return true, nil, true
	case "submodule":
		switch first {
		case "status", "summary", "init", "sync", "set-branch", "set-url", "absorbgitdirs":
			return false, nil, false
		}
		return true, nil, true
	case "lfs":
		if first == "pull" || first == "checkout" || first == "\x00" {
			return true, nil, true
		}
	}
	return false, nil, false
}

// gitCleanWrite reads the arguments of git clean in order. In a cluster of
// short options, e takes the rest of the cluster or the next word as its
// value (-fde build, -fdebuild), so a later n is part of that value and not
// --dry-run.
func gitCleanWrite(args []shellToken) (whole bool, specs []shellToken, writes bool) {
	dashDash := false
	for i := 0; i < len(args); i++ {
		w := args[i]
		v := w.value
		if dashDash || !strings.HasPrefix(v, "-") || len(v) < 2 || w.unresolved && !strings.HasPrefix(w.raw, "-") {
			specs = append(specs, w)
			continue
		}
		switch {
		case v == "--":
			dashDash = true
		case v == "--dry-run":
			return false, nil, false
		case v == "--exclude":
			i++
		case strings.HasPrefix(v, "--"):
		default:
			for j := 1; j < len(v); j++ {
				if v[j] == 'n' {
					return false, nil, false
				}
				if v[j] == 'e' {
					if j == len(v)-1 {
						i++
					}
					break
				}
			}
		}
	}
	if len(specs) > 0 {
		return false, specs, true
	}
	return true, nil, true
}

// gitOperandsArePaths reports whether every operand of git checkout without
// "--" is a file or directory that exists, so git reads them as pathspecs
// and not as a branch to switch to. Read relative to the process directory,
// which is a guess; a wrong guess reads the call as a switch of the whole
// tree, which is the stricter reading.
func gitOperandsArePaths(ops []shellToken, dir string) bool {
	for _, o := range ops {
		if o.unresolved || o.value == "" || strings.ContainsAny(o.value, "*?[") {
			return false
		}
		p := o.value
		if !rootedWord(p) {
			cands := literalPathCandidates(strings.TrimRight(dir, "/") + "/" + p)
			if len(cands) == 0 {
				return false
			}
			p = cands[0]
		}
		if _, err := fsStat(p); err != nil {
			return false
		}
	}
	return true
}
