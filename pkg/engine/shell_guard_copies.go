package engine

import (
	"path/filepath"
	"slices"
	"strings"
)

// A program that copies the content of a file to another file passes on
// what the file holds: a copy of a download is a download, however it is
// made (cp a.sh b.sh, dd if=a.sh of=b.sh, rsync a.sh b.sh, sponge b.sh <
// a.sh, cat a.sh > b.sh, split a.sh b). The readers here record the files
// such programs write (guardNames.record), and give the output of a
// program that writes what it reads the mark of what it reads
// (guardNames.readsFetched). Wrappers (sudo, env, nice, timeout, busybox,
// toybox) are removed first, as for any command (guardUnwrap).

// guardCopySpec is how a program of guardCopiers names its files: SRC...
// DST, with options whose value is the next word.
type guardCopySpec struct {
	// vals are the options whose value is the next word.
	vals map[string]bool
	// target: -t DIR and --target-directory=DIR name the destination.
	target bool
	// remote: an operand HOST:PATH names a file on another machine.
	remote bool
}

// guardCopyValueOpts are the options of cp, mv, install and ln whose value
// is the next word.
var guardCopyValueOpts = map[string]bool{
	"-t": true, "-S": true, "-m": true, "-o": true, "-g": true,
	"--target-directory": true, "--suffix": true, "--mode": true, "--owner": true, "--group": true,
}

// guardCopiers are the programs that copy their source operands to the
// last operand, or into the directory it names.
var guardCopiers = map[string]guardCopySpec{
	"cp": {vals: guardCopyValueOpts, target: true}, "mv": {vals: guardCopyValueOpts, target: true},
	"install": {vals: guardCopyValueOpts, target: true}, "ln": {vals: guardCopyValueOpts, target: true},
	"gcp": {vals: guardCopyValueOpts, target: true},
	"rsync": {remote: true, vals: map[string]bool{
		"-e": true, "--rsh": true, "-f": true, "--filter": true, "--exclude": true, "--include": true,
		"--exclude-from": true, "--include-from": true, "--files-from": true, "-T": true, "--temp-dir": true,
		"--compare-dest": true, "--copy-dest": true, "--link-dest": true, "-B": true, "--block-size": true,
		"--chmod": true, "--chown": true, "--usermap": true, "--groupmap": true, "--log-file": true,
		"--partial-dir": true, "--backup-dir": true, "--suffix": true, "--password-file": true, "--port": true,
		"-M": true, "--remote-option": true, "--rsync-path": true, "--timeout": true, "--max-size": true,
		"--min-size": true, "--bwlimit": true, "--info": true, "--debug": true, "--out-format": true,
	}},
	"scp": {remote: true, vals: map[string]bool{
		"-c": true, "-F": true, "-i": true, "-J": true, "-l": true, "-o": true, "-P": true, "-S": true,
		"-D": true, "-X": true,
	}},
	"ditto": {vals: map[string]bool{"--arch": true, "--bom": true}},
}

// guardRemoteOperand reports whether an operand of rsync or scp names a
// file on another machine: HOST:PATH, USER@HOST:PATH or rsync://HOST/PATH.
func guardRemoteOperand(v string) bool {
	if strings.HasPrefix(v, "rsync://") {
		return true
	}
	i := strings.IndexByte(v, ':')
	return i > 0 && !strings.Contains(v[:i], "/") && !windowsVolumeWord(v)
}

// guardWordAfter returns the part of the word w after prefix (dd if=FILE,
// --output=FILE) as a word of its own. A word with an expansion keeps the
// text after the prefix, so that guardWordKey names its file; when the
// prefix is quoted with the rest the word has no key.
func guardWordAfter(w shellToken, prefix string) (shellToken, bool) {
	if w.kind != tokWord || !strings.HasPrefix(w.value, prefix) {
		return shellToken{}, false
	}
	t := shellToken{kind: tokWord, value: w.value[len(prefix):], unresolved: w.unresolved}
	switch {
	case strings.HasPrefix(w.raw, prefix):
		t.raw = w.raw[len(prefix):]
	case !w.unresolved:
		t.raw = t.value
	}
	return t, true
}

// dd records the file dd of=FILE writes: what if=FILE holds, or what dd
// reads on standard input.
func (n *guardNames) dd(args []shellToken, cwd string, in guardPipeIn) {
	var src, dst shellToken
	hasSrc, hasDst, appends := false, false, false
	for _, a := range args {
		if t, ok := guardWordAfter(a, "if="); ok {
			src, hasSrc = t, true
		}
		if t, ok := guardWordAfter(a, "of="); ok {
			dst, hasDst = t, true
		}
		if strings.HasPrefix(a.value, "oflag=") && strings.Contains(a.value, "append") ||
			strings.HasPrefix(a.value, "conv=") && strings.Contains(a.value, "notrunc") {
			appends = true
		}
	}
	if !hasDst {
		return // the output is standard output (readsFetched)
	}
	f := guardStreamFile(in.stream())
	switch {
	case hasSrc:
		f = n.source("dd", src, dst, cwd)
	case !in.piped:
		f = guardFile{kind: guardFileUnknown}
	}
	n.write(dst, cwd, f, appends)
}

// objcopy records the file objcopy IN OUT writes: a copy of IN.
func (n *guardNames) objcopy(args []shellToken, cwd string) {
	vals := map[string]bool{"-I": true, "-O": true, "-B": true, "-F": true, "-j": true, "-R": true, "-K": true,
		"-N": true, "-G": true, "-L": true, "-W": true, "-i": true, "-b": true, "--input-target": true,
		"--output-target": true, "--target": true, "--only-section": true, "--remove-section": true,
		"--keep-symbol": true, "--strip-symbol": true, "--add-section": true, "--update-section": true,
		"--dump-section": true, "--set-section-flags": true, "--rename-section": true, "--redefine-sym": true}
	var ops []shellToken
	for i := 0; i < len(args); i++ {
		v := args[i].value
		switch {
		case vals[v]:
			i++
		case strings.HasPrefix(v, "-") && len(v) > 1:
		default:
			ops = append(ops, args[i])
		}
	}
	if len(ops) < 2 || ops[1].unresolved && ops[1].raw == "" {
		return
	}
	n.write(ops[1], cwd, n.source("objcopy", ops[0], ops[1], cwd), false)
}

// guardPrefixFiles are the files split or csplit wrote: names that start
// with prefix (a cleaned path under the working directory) and go on with
// a suffix of lower-case letters and digits, then suffix. anyRest: the
// suffix format is the caller's (csplit -b), so any rest of a name counts.
type guardPrefixFiles struct {
	prefix, suffix string
	anyRest        bool
	f              guardFile
}

// prefixed returns what a file with the key k holds when split or csplit
// wrote it (guardPrefixFiles); the latest split wins.
func (n *guardNames) prefixed(k string) (guardFile, bool) {
	for i := len(n.prefixes) - 1; i >= 0; i-- {
		p := n.prefixes[i]
		rest, ok := strings.CutPrefix(k, p.prefix)
		if !ok {
			continue
		}
		if rest, ok = strings.CutSuffix(rest, p.suffix); !ok || rest == "" || strings.Contains(rest, "/") {
			continue
		}
		if p.anyRest || strings.Trim(rest, "abcdefghijklmnopqrstuvwxyz0123456789") == "" {
			return p.f, true
		}
	}
	return guardFile{}, false
}

// guardSplitValueOpts are the options of split and csplit whose value is
// the next word, other than the prefix and the suffix ones split reads.
var guardSplitValueOpts = map[string]map[string]bool{
	"split": {"-a": true, "-b": true, "-C": true, "-l": true, "-n": true, "-t": true, "--suffix-length": true,
		"--bytes": true, "--line-bytes": true, "--lines": true, "--number": true, "--separator": true,
		"--filter": true},
	"csplit": {"-n": true, "--digits": true},
}

// split records the files split [FILE [PREFIX]] and csplit [-f PREFIX]
// FILE PATTERN... write: pieces of what FILE (or standard input, for "-"
// or no FILE) holds, under names the guard knows only by their prefix.
// Pieces of a text the guard can read are text it cannot read. A FILE the
// text did not write is not recorded.
func (n *guardNames) split(prog string, args []shellToken, cwd string, in guardPipeIn) {
	prefix := plainWord("x")
	if prog == "csplit" {
		prefix = plainWord("xx")
	}
	suffix, anyRest := "", false
	var ops []shellToken
	for i := 0; i < len(args); i++ {
		a := args[i]
		v := a.value
		next := func() shellToken {
			i++
			if i < len(args) {
				return args[i]
			}
			return shellToken{}
		}
		switch {
		case v == "--":
			ops = append(ops, args[i+1:]...)
			i = len(args)
		case prog == "split" && v == "--additional-suffix":
			suffix = next().value
		case prog == "split" && strings.HasPrefix(v, "--additional-suffix="):
			suffix = strings.TrimPrefix(v, "--additional-suffix=")
		case prog == "csplit" && (v == "-f" || v == "--prefix"):
			prefix = next()
		case prog == "csplit" && strings.HasPrefix(v, "--prefix="):
			prefix, _ = guardWordAfter(a, "--prefix=")
		case prog == "csplit" && strings.HasPrefix(v, "-f") && len(v) > 2:
			prefix, _ = guardWordAfter(a, "-f")
		case prog == "csplit" && (v == "-b" || v == "--suffix-format"):
			next()
			anyRest = true
		case prog == "csplit" && (strings.HasPrefix(v, "-b") || strings.HasPrefix(v, "--suffix-format=")):
			anyRest = true
		case guardSplitValueOpts[prog][v]:
			next()
		case strings.HasPrefix(v, "-") && len(v) > 1:
		default:
			ops = append(ops, a)
		}
	}
	var f guardFile
	if len(ops) == 0 || !ops[0].unresolved && ops[0].value == "-" {
		if !in.piped {
			return
		}
		f = guardStreamFile(in.stream())
	} else {
		var ok bool
		if f, ok = n.file(ops[0], cwd); !ok {
			return
		}
	}
	if f.kind != guardFileFetched {
		f = guardFile{kind: guardFileUnknown}
	}
	if prog == "split" && len(ops) > 1 {
		prefix = ops[1]
	}
	k, ok := guardWordKey(prefix, cwd)
	if !ok {
		if f.kind == guardFileFetched {
			n.fetchedAny = true
		}
		return
	}
	if strings.HasSuffix(prefix.value, "/") {
		k += "/"
	}
	n.prefixes = append(n.prefixes, guardPrefixFiles{prefix: k, suffix: suffix, anyRest: anyRest, f: f})
}

// guardFilterSpec is how a program of guardContentFilters names an output
// file other than standard output.
type guardFilterSpec struct {
	// outs are the options whose value is the output file (-o FILE,
	// --output=FILE, -out FILE).
	outs []string
	// outOperand is the operand that names the output file, from 1, or 0.
	outOperand int
	// vals are the options whose value is the next word, for outOperand.
	vals []string
}

// guardContentFilters are the programs whose output is the content of the
// files they read, as it is or changed (cat, head, sed, sort), compressed
// or decoded. A program whose output is about a file (wc, sha256sum, ls)
// is not one: its output holds none of the file's text.
var guardContentFilters = map[string]guardFilterSpec{
	"cat": {}, "tac": {}, "pv": {}, "head": {}, "tail": {}, "sed": {}, "gsed": {}, "tr": {},
	"rev": {}, "cut": {}, "paste": {}, "fold": {}, "fmt": {}, "expand": {}, "unexpand": {}, "nl": {},
	"uniq": {}, "grep": {}, "egrep": {}, "fgrep": {}, "awk": {}, "gawk": {}, "mawk": {}, "nawk": {},
	"dd":     {},
	"sort":   {outs: []string{"-o", "--output"}},
	"iconv":  {outs: []string{"-o", "--output"}},
	"base64": {outs: []string{"-o", "--output"}}, "base32": {}, "basenc": {},
	"uudecode": {outs: []string{"-o", "--output-file"}},
	"openssl":  {outs: []string{"-out"}},
	"xxd":      {outOperand: 2, vals: []string{"-c", "-g", "-l", "-s", "-o", "-n", "-C", "-cols", "-len", "-seek"}},
	"gzip":     {}, "gunzip": {}, "zcat": {}, "gzcat": {}, "pigz": {}, "unpigz": {},
	"bzip2": {}, "bunzip2": {}, "bzcat": {}, "xz": {}, "unxz": {}, "xzcat": {}, "lzma": {}, "unlzma": {},
	"lzcat": {}, "zstd": {}, "unzstd": {}, "zstdcat": {}, "lz4": {}, "unlz4": {}, "lz4cat": {},
}

// readsFetched reports whether the command words run a program of
// guardContentFilters on a file that a download or a decoder in the text
// wrote: an operand, or the value of an option (dd if=FILE, openssl -in
// FILE, --input=FILE). Its output is then fetched text, as the output of
// the program is when it reads fetched text on standard input.
func (n *guardNames) readsFetched(words []shellToken, cwd string) bool {
	if n == nil {
		return false
	}
	rest, _ := guardUnwrap(words)
	if len(rest) == 0 || rest[0].unresolved {
		return false
	}
	if _, ok := guardContentFilters[filepath.Base(rest[0].value)]; !ok {
		return false
	}
	for _, a := range rest[1:] {
		w := a
		if eq := strings.IndexByte(a.value, '='); eq > 0 && !strings.Contains(a.value[:eq], "/") {
			w, _ = guardWordAfter(a, a.value[:eq+1])
		}
		if f, ok := n.file(w, cwd); ok && f.kind == guardFileFetched {
			return true
		}
	}
	return false
}

// filterOutputs records the output files a program of guardContentFilters
// names (sort -o FILE, openssl -out FILE, xxd -r IN OUT): they hold fetched
// text when the program decodes, reads fetched text on standard input, or
// reads a fetched file. uudecode with no -o writes the file its input
// names, which the guard does not know.
func (n *guardNames) filterOutputs(prog string, rest []shellToken, cwd string, in guardPipeIn) {
	fetched := guardFetchesOrDecodes(rest) || in.piped && in.fetched || n.readsFetched(rest, cwd)
	if !fetched {
		return
	}
	spec := guardContentFilters[prog]
	args := rest[1:]
	named, operand := false, 0
	for i := 0; i < len(args); i++ {
		a := args[i]
		v := a.value
		switch {
		case slices.Contains(spec.outs, v):
			if i+1 < len(args) {
				n.write(args[i+1], cwd, guardFile{kind: guardFileFetched}, false)
				named = true
			}
			i++
		case strings.HasPrefix(v, "--") && strings.Contains(v, "="):
			name, _, _ := strings.Cut(v, "=")
			if slices.Contains(spec.outs, name) {
				if t, ok := guardWordAfter(a, name+"="); ok {
					n.write(t, cwd, guardFile{kind: guardFileFetched}, false)
					named = true
				}
			}
		case slices.Contains(spec.vals, v):
			i++
		case strings.HasPrefix(v, "-") && len(v) > 1:
		default:
			if operand++; operand == spec.outOperand {
				n.write(a, cwd, guardFile{kind: guardFileFetched}, false)
				named = true
			}
		}
	}
	if prog == "uudecode" && !named {
		n.fetchedAny = true
	}
}
