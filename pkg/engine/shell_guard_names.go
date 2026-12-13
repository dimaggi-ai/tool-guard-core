package engine

import (
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// A command text can write a file, or give a program a new name, in one
// part and run it in a later one: `echo … > x.sh && sh x.sh`, `curl -o
// x.sh URL && sh x.sh`, `ln -s /sbin/mkfs.ext4 foo && ./foo /dev/sda1`,
// `hash -p /sbin/mkfs.ext4 foo; foo /dev/sda1`, `alias foo=…; foo`. The
// guard follows that with one model, guardNames: each part of the text that
// writes a file or names a program records what the name now holds, and
// every place that runs a name (a program word, the script of a shell, of
// source or of an interpreter) asks it what the name holds (guardNames.run):
//
//   - text the guard can read (guardProducerText) is read as the commands
//     of a shell script;
//   - text a download or a decoder made is run as fetched text;
//   - a program copied, moved, linked or hashed under a new name is checked
//     as the program it is;
//   - an alias is expanded with the words after it;
//   - anything else the guard cannot read, so running it asks.
//
// A name the text did not write is not in the model, so the build outputs
// a coding session runs (go build -o bin/app . && ./bin/app, make &&
// ./a.out) are read as before.

// guardFileKind is what a name holds.
type guardFileKind int

const (
	// guardFileText: text the guard can read.
	guardFileText guardFileKind = iota
	// guardFileFetched: text a download or a decoder made.
	guardFileFetched
	// guardFileUnknown: text the guard cannot read.
	guardFileUnknown
	// guardFileProgram: the program at prog, under another name.
	guardFileProgram
)

type guardFile struct {
	kind guardFileKind
	text string
	prog string
}

// guardStreamFile is the file a command writes from a stream.
func guardStreamFile(s guardStream) guardFile {
	switch {
	case s.fetched:
		return guardFile{kind: guardFileFetched}
	case s.hasLiteral:
		return guardFile{kind: guardFileText, text: s.literal}
	}
	return guardFile{kind: guardFileUnknown}
}

// guardNamesMaxRuns is the number of names one command text resolves
// again (a link to a link, an alias that names another).
const guardNamesMaxRuns = 64

// guardNames is what the names of one command text hold (see above). It
// is shared by the texts the command runs: a file stays on disk for a
// shell the command starts.
type guardNames struct {
	// files are the files the text wrote, by cleaned path under the
	// working directory.
	files map[string]guardFile
	// hashed are the names hash -p (bash) and hash NAME=PATH (zsh) set,
	// and aliases the values of the aliases the text defines.
	hashed  map[string]guardFile
	aliases map[string]guardFile
	// path: the text sets PATH, so a name with no slash may run a file it
	// wrote. moved: it changes directory, so a relative name may name a
	// file it wrote under another directory.
	path, moved bool
	// fetchedAny: a download wrote files the guard cannot name.
	fetchedAny bool
	// prefixes are the files split and csplit wrote under names that
	// start with a prefix (guardPrefixFiles).
	prefixes []guardPrefixFiles
	runs     int
	// exports are the assignments the commands after them inherit, of the
	// variables a program reads (shell_guard_vars.go). They are kept for
	// the rest of the text, in the shells it starts too.
	exports []*guardExport
	// exportUnread: the text exports a variable whose name the guard
	// cannot read (for v in …; do export $v; done), which may be any
	// variable a later program reads.
	exportUnread bool
}

// guardExport is one exported assignment NAME=VALUE.
type guardExport struct {
	w shellToken
	// judging counts the checks of the value under way: the commands the
	// value runs do not read it again. gone: unset NAME removed it.
	judging int
	gone    bool
}

func newGuardNames() *guardNames {
	return &guardNames{files: map[string]guardFile{}, hashed: map[string]guardFile{}, aliases: map[string]guardFile{}}
}

// key is the path of p under cwd, with slashes. On Windows the directory
// of the call is a native path (C:\work) and a word can name a drive path:
// both are read with slashes, and a drive path is not joined onto cwd, so a
// name the text finds under cwd (find . -exec sh {} \;) has the key it was
// written with.
func guardNameKey(p, cwd string) string {
	if netWindows {
		p, cwd = strings.ReplaceAll(p, `\`, "/"), strings.ReplaceAll(cwd, `\`, "/")
	}
	if !rootedWord(p) {
		p = path.Join(cwd, p)
	}
	return path.Clean(p)
}

// guardWordKey is the key of the file a path word names: its path under
// cwd, or, for a word that holds a variable the guard cannot read ("$t"
// after t=$(mktemp), read f, "$1"), the word with each variable written
// as its name between shellUnresolvedMark bytes. The same variable names
// the same file everywhere in the text, however it is quoted or braced:
// "$t", $t and "${t}" are one key, and "$t" and "$u" are two. Literal
// parts keep their place ("$d/x.sh"), and a word that starts with a
// literal relative part is read under cwd. ok is false for a word whose
// file the guard cannot name: a command substitution, an expansion with an
// operator (${t:-x}), a glob, a value that changes at each use ($RANDOM),
// or a word whose path is empty.
//
// A variable assigned again between the write and the run names another
// file in the shell but the same key here; the guard then reads the file
// it wrote, which is the strict side.
func guardWordKey(p shellToken, cwd string) (string, bool) {
	if !p.unresolved {
		if p.value == "" || p.value == "-" || strings.HasPrefix(p.value, "/dev/") {
			return "", false
		}
		return guardNameKey(p.value, cwd), true
	}
	var b strings.Builder
	single, double, vars := false, false, 0
	raw := p.raw
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case single:
			if c == '\'' {
				single = false
			} else {
				b.WriteByte(c)
			}
		case c == '\'' && !double:
			single = true
		case c == '"':
			double = !double
		case c == '\\' && i+1 < len(raw):
			i++
			b.WriteByte(raw[i])
		case c == '`' || !double && strings.IndexByte("*?[~", c) >= 0:
			return "", false
		case c == '$':
			name, n, ok := guardWordVar(raw[i+1:])
			if !ok {
				return "", false
			}
			if name == "" {
				b.WriteByte(c) // a lone $ is literal
				continue
			}
			b.WriteByte(shellUnresolvedMark)
			b.WriteString(name)
			b.WriteByte(shellUnresolvedMark)
			vars++
			i += n
		default:
			b.WriteByte(c)
		}
	}
	k := b.String()
	if vars == 0 || single || double || k == "" {
		return "", false
	}
	if k[0] == shellUnresolvedMark {
		return path.Clean(k), true
	}
	return guardNameKey(k, cwd), true
}

// guardWordVar reads the variable after a "$" at the start of s: NAME,
// {NAME}, a digit or {DIGITS}. It returns the name and the bytes it took.
// A $ that starts no expansion ($ at the end, "$/") gives an empty name;
// ok is false for an expansion the key cannot hold ($(…), ${t:-x}, $@,
// $RANDOM).
func guardWordVar(s string) (name string, n int, ok bool) {
	if s == "" {
		return "", 0, true
	}
	braced := s[0] == '{'
	j := 0
	if braced {
		j = 1
	}
	k := j
	switch {
	case k < len(s) && s[k] >= '0' && s[k] <= '9':
		k++
		for braced && k < len(s) && s[k] >= '0' && s[k] <= '9' {
			k++
		}
	default:
		for k < len(s) && (s[k] == '_' || s[k] >= 'a' && s[k] <= 'z' || s[k] >= 'A' && s[k] <= 'Z' || k > j && s[k] >= '0' && s[k] <= '9') {
			k++
		}
	}
	name = s[j:k]
	if braced {
		if name == "" || k >= len(s) || s[k] != '}' {
			return "", 0, false
		}
		k++
	}
	if name == "" {
		if s[0] == '$' {
			return "$", 1, true // $$, the process ID, is the same at each use
		}
		if strings.IndexByte("({@*#?!-", s[0]) >= 0 {
			return "", 0, false
		}
		return "", 0, true
	}
	if name == "RANDOM" || name == "SRANDOM" || name == "EPOCHREALTIME" || name == "EPOCHSECONDS" || name == "SECONDS" {
		return "", 0, false
	}
	return name, k, true
}

// write records that p now holds f; an append (>>) adds to what it
// holds.
func (n *guardNames) write(p shellToken, cwd string, f guardFile, appends bool) {
	k, ok := guardWordKey(p, cwd)
	if !ok {
		return
	}
	if old, ok := n.files[k]; ok && appends {
		switch {
		case old.kind == guardFileFetched || f.kind == guardFileFetched:
			f = guardFile{kind: guardFileFetched}
		case old.kind == guardFileText && f.kind == guardFileText:
			f.text = old.text + f.text
		default:
			f = guardFile{kind: guardFileUnknown}
		}
	} else if appends && f.kind == guardFileText {
		// The file may hold text from before the command.
		f = guardFile{kind: guardFileUnknown}
	}
	n.files[k] = f
}

// file returns what the text wrote at the path p.
func (n *guardNames) file(p shellToken, cwd string) (guardFile, bool) {
	k, ok := guardWordKey(p, cwd)
	if !ok {
		return guardFile{}, false
	}
	if f, ok := n.files[k]; ok {
		return f, true
	}
	if f, ok := n.prefixed(k); ok {
		return f, true
	}
	if n.moved && !p.unresolved && !path.IsAbs(p.value) {
		// After cd the guard does not know the directory: a written file
		// with the same name may be the one.
		base := path.Base(p.value)
		for k, f := range n.files {
			if path.Base(k) == base {
				return f, true
			}
		}
	}
	return guardFile{}, false
}

// program returns what the program word w runs when the text named it: an
// alias, a hashed name, a written file at its path, or with PATH changed a
// written file with its name.
func (n *guardNames) program(w shellToken, cwd string) (f guardFile, alias, ok bool) {
	if w.unresolved {
		// "$t" after the text wrote "$t" (guardWordKey).
		f, ok = n.file(w, cwd)
		return f, false, ok
	}
	if w.value == "" {
		return guardFile{}, false, false
	}
	if !strings.Contains(w.value, "/") {
		if a, ok := n.aliases[w.value]; ok && w.raw == w.value {
			return a, true, true
		}
		if h, ok := n.hashed[w.value]; ok {
			return h, false, true
		}
		if !n.path {
			return guardFile{}, false, false
		}
		for k, f := range n.files {
			if path.Base(k) == w.value {
				return f, false, true
			}
		}
		return guardFile{}, false, false
	}
	f, ok = n.file(w, cwd)
	return f, false, ok
}

// knows reports whether the program word w names something the text
// wrote or set (program).
func (n *guardNames) knows(w shellToken, cwd string) bool {
	if n == nil {
		return false
	}
	_, _, ok := n.program(w, cwd)
	return ok
}

// guardNamedSink is how a name runs.
type guardNamedSink int

const (
	// guardSinkProgram: the name is the program of a command.
	guardSinkProgram guardNamedSink = iota
	// guardSinkScript: a shell or source reads the file as its commands.
	guardSinkScript
	// guardSinkInterp: another interpreter (python3, node) reads it.
	guardSinkInterp
)

// run checks a name the text wrote, run as sink, and reports whether the
// guard read it. again checks the command with the program the name stands
// for in its place (guardFileProgram).
func (n *guardNames) run(f guardFile, sink guardNamedSink, cwd string, depth int, in guardPipeIn, res *guardResult, again func(prog string)) {
	switch f.kind {
	case guardFileText:
		if sink == guardSinkInterp || sink == guardSinkProgram && !guardShellScript(f.text) {
			// python3 x.py runs the text as Python, as python3 -c TEXT
			// does; the guard reads neither.
			return
		}
		r := guardTextIn(f.text, cwd, depth+1, in.stream(), in.vars, n)
		res.raise(r.verdict, r.reason)
	case guardFileFetched:
		if sink == guardSinkProgram {
			res.raise(guardAsk, "the command runs a program file that a download or a decoder in the same command wrote")
		} else {
			res.raise(guardDeny, "the command runs a script that a download or a decoder in the same command wrote")
		}
	case guardFileUnknown:
		if sink != guardSinkInterp {
			res.raise(guardAsk, "the command runs a file that an earlier part of the command wrote, and the guard cannot read what it holds")
		}
	case guardFileProgram:
		if n.runs++; n.runs > guardNamesMaxRuns || depth >= guardMaxDepth {
			res.raise(guardAsk, "the command renames more programs than the guard reads")
			return
		}
		again(f.prog)
	}
}

// guardShellScript reports whether a file with text runs as a shell
// script: it has no #! line, or one that names a shell.
func guardShellScript(text string) bool {
	if !strings.HasPrefix(text, "#!") {
		return true
	}
	line, _, _ := strings.Cut(text[2:], "\n")
	fields := strings.Fields(line)
	for len(fields) > 0 {
		b := filepath.Base(fields[0])
		if b == "env" || strings.HasPrefix(fields[0], "-") {
			fields = fields[1:]
			continue
		}
		return guardShells[b]
	}
	return true
}

// guardNamedWord is a word that names prog.
func guardNamedWord(prog string) shellToken {
	return shellToken{kind: tokWord, value: prog, raw: guardShellQuote(prog)}
}

// guardRunNamed checks the program word of a command (rest[0]) when the
// text named it. done: the guard read the command through the name (an
// alias, a renamed program), so the checks of the program word itself do
// not apply.
func guardRunNamed(rest []shellToken, cwd string, depth int, in guardPipeIn, res *guardResult) (done bool) {
	n := in.names
	if n == nil || len(rest) == 0 {
		return false
	}
	f, alias, ok := n.program(rest[0], cwd)
	if !ok {
		if n.fetchedAny && !rest[0].unresolved && strings.Contains(rest[0].value, "/") && !path.IsAbs(rest[0].value) {
			res.raise(guardAsk, "the command runs a program file that a download or a decoder in the same command may have written")
		}
		if !rest[0].unresolved {
			// curl … | tar xz && cd x && make: make runs the recipes of a
			// Makefile the download may have written (shell_guard_fetched.go).
			guardFetchedCwd(filepath.Base(rest[0].value), n, cwd, res)
		}
		return false
	}
	if alias {
		if f.kind != guardFileText {
			res.raise(guardAsk, "the command runs an alias whose value the guard cannot read")
			return true
		}
		// An alias is not expanded again inside its own value.
		name := rest[0].value
		delete(n.aliases, name)
		defer func() { n.aliases[name] = f }()
		if n.runs++; n.runs > guardNamesMaxRuns {
			res.raise(guardAsk, "the command renames more programs than the guard reads")
			return true
		}
		r := guardTextIn(f.text+" "+pubRawJoin(rest[1:]), cwd, depth+1, in.stream(), in.vars, n)
		res.raise(r.verdict, r.reason)
		return true
	}
	n.run(f, guardSinkProgram, cwd, depth, in, res, func(prog string) {
		words := append([]shellToken{guardNamedWord(prog)}, rest[1:]...)
		guardWords(words, cwd, depth+1, in, res)
	})
	return f.kind == guardFileProgram
}

// guardRunScript checks the script file word args[i] of a shell, source
// or an interpreter (sink) when the text wrote it. again checks the call
// with the program file a renamed name stands for.
func guardRunScript(args []shellToken, i int, sink guardNamedSink, cwd string, depth int, in guardPipeIn, res *guardResult, again func(args []shellToken)) {
	n := in.names
	if n == nil || i >= len(args) {
		return
	}
	f, ok := n.file(args[i], cwd)
	if !ok {
		if n.fetchedAny && !args[i].unresolved && !path.IsAbs(args[i].value) {
			res.raise(guardAsk, "the command runs a script that a download or a decoder in the same command may have written")
		}
		return
	}
	n.run(f, sink, cwd, depth, in, res, func(prog string) {
		a := append([]shellToken(nil), args...)
		a[i] = guardNamedWord(prog)
		again(a)
	})
}

// record adds what a simple command (words, after its assignments) names
// or writes, with in its standard input and out its output: tee and sponge
// write their input, curl and wget write downloads, the programs of
// guardCopiers, dd, split, csplit and objcopy copy a file or give a file or
// a program a new name, a program of guardContentFilters writes what it
// reads to an output file it names, hash and alias name programs, and cd
// moves the directory.
func (n *guardNames) record(words []shellToken, cwd string, in guardPipeIn) {
	rest, _ := guardUnwrap(words)
	if len(rest) == 0 || rest[0].unresolved {
		return
	}
	prog := filepath.Base(rest[0].value)
	args := rest[1:]
	switch prog {
	case "tee", "sponge":
		f := guardStreamFile(in.stream())
		if !in.piped {
			f = guardFile{kind: guardFileUnknown}
		}
		appends := false
		for _, a := range args {
			switch {
			case a.value == "-a" || a.value == "--append":
				appends = true
			case strings.HasPrefix(a.value, "-") && len(a.value) > 1:
			default:
				n.write(a, cwd, f, appends)
			}
		}
	case "curl", "wget":
		n.download(prog, args, cwd)
	case "tar", "bsdtar", "gtar", "unzip", "7z", "7za", "7zz", "cpio", "gunzip", "bunzip2", "unxz", "unlzma",
		"unzstd", "gzip", "bzip2", "xz", "lzma", "zstd", "lz4":
		// An archive a download made, unpacked: its files hold fetched
		// text under names the guard does not know (tar reads them from
		// the archive).
		if guardUnpacks(prog, args) && n.fetchedInput(args, cwd, in) {
			n.fetchedAny = true
		}
	case "cp", "mv", "install", "ln", "gcp", "rsync", "scp", "ditto":
		n.copy(prog, args, cwd)
	case "dd":
		n.dd(args, cwd, in)
	case "split", "csplit", "gsplit", "gcsplit":
		n.split(strings.TrimPrefix(prog, "g"), args, cwd, in)
	case "objcopy", "gobjcopy", "llvm-objcopy":
		n.objcopy(args, cwd)
	case "hash":
		n.hash(args)
	case "alias":
		for _, a := range args {
			name, val, ok := strings.Cut(a.value, "=")
			if !ok || name == "" || strings.HasPrefix(name, "-") {
				continue
			}
			if a.unresolved {
				n.aliases[name] = guardFile{kind: guardFileUnknown}
			} else {
				n.aliases[name] = guardFile{kind: guardFileText, text: val}
			}
		}
	case "unalias":
		for _, a := range args {
			if a.value == "-a" {
				n.aliases = map[string]guardFile{}
			}
			delete(n.aliases, a.value)
		}
	case "cd", "pushd", "popd", "chdir":
		n.moved = true
	default:
		if _, ok := guardContentFilters[prog]; ok {
			n.filterOutputs(prog, rest, cwd, in)
		}
	}
}

// inputFetched reports whether the words of a command name a file that a
// download or a decoder in the text wrote, or a directory that holds one:
// a file word, the value glued to an option (--file=A.TAR), or a directory
// a search walks (rg --pre=CMD PATTERN DIR). After a download wrote files
// the guard cannot name, any relative word may name one.
func (n *guardNames) inputFetched(words []shellToken, cwd string) bool {
	if n == nil {
		return false
	}
	for _, a := range words {
		w, opt := a, strings.HasPrefix(a.value, "-")
		if eq := strings.IndexByte(a.value, '='); opt && eq > 0 {
			w, _ = guardWordAfter(a, a.value[:eq+1])
		}
		if f, ok := n.file(w, cwd); ok && f.kind == guardFileFetched {
			return true
		}
		if opt || w.unresolved || w.value == "" {
			continue
		}
		if n.fetchedUnder(guardNameKey(w.value, cwd)) || n.fetchedAny && !rootedWord(w.value) {
			return true
		}
	}
	return false
}

// fetchedInput reports whether a command reads fetched text: on its
// standard input, or in a file of its words that a download in the text
// wrote.
func (n *guardNames) fetchedInput(args []shellToken, cwd string, in guardPipeIn) bool {
	if in.piped && in.fetched {
		return true
	}
	for _, a := range args {
		if f, ok := n.file(a, cwd); ok && f.kind == guardFileFetched {
			return true
		}
	}
	return false
}

// guardUnpacks reports whether an archiver or a decompressor call writes
// the files it unpacks: tar -x (x in the first word or an option cluster,
// --extract, --get), unzip unless it lists, tests or prints (-l, -t, -v,
// -Z, -p, -c, -z), 7z x and e, cpio -i, and gunzip and the other
// decompressors (gzip -d, xz -d …) unless they write to standard output
// (-c) or only test or list (-t, -l).
func guardUnpacks(prog string, args []shellToken) bool {
	var opts []string
	var words []string
	for _, a := range args {
		if a.unresolved {
			continue
		}
		v := a.value
		switch {
		case strings.HasPrefix(v, "--"):
			opts = append(opts, v)
		case strings.HasPrefix(v, "-") && len(v) > 1:
			opts = append(opts, v)
		default:
			words = append(words, v)
		}
	}
	short := func(letters string) bool {
		for _, o := range opts {
			if !strings.HasPrefix(o, "--") && strings.ContainsAny(o[1:], letters) {
				return true
			}
		}
		return false
	}
	long := func(names ...string) bool {
		for _, o := range opts {
			name, _, _ := strings.Cut(o, "=")
			if slices.Contains(names, name) {
				return true
			}
		}
		return false
	}
	switch prog {
	case "tar", "bsdtar", "gtar":
		if len(args) > 0 && !args[0].unresolved && !strings.HasPrefix(args[0].value, "-") &&
			strings.Contains(args[0].value, "x") {
			return true // tar xzf A
		}
		return short("x") || long("--extract", "--get")
	case "unzip":
		return !short("ltvZpcz")
	case "7z", "7za", "7zz":
		return len(words) > 0 && (words[0] == "x" || words[0] == "e")
	case "cpio":
		return short("i") || long("--extract")
	case "gzip", "bzip2", "xz", "lzma", "zstd", "lz4":
		if !short("d") && !long("--decompress", "--uncompress") {
			return false
		}
	}
	return !short("ctl") && !long("--stdout", "--to-stdout", "--test", "--list")
}

// download records the files curl or wget writes as fetched.
func (n *guardNames) download(prog string, args []shellToken, cwd string) {
	c := readDownloadCall(prog, args)
	fetched := guardFile{kind: guardFileFetched}
	if c.hidden || c.serverName || len(c.expandWrites) > 0 || prog == "wget" && c.recursive {
		n.fetchedAny = true
	}
	dirs := c.dirs
	if len(dirs) == 0 || c.next {
		dirs = append(dirs, dotWord)
	}
	for _, f := range c.files {
		n.write(f, cwd, fetched, false)
	}
	for _, d := range dirs {
		if d.unresolved {
			n.fetchedAny = true
			continue
		}
		dir := guardNameKey(d.value, cwd)
		for _, o := range c.outs {
			switch {
			case o.unresolved || curlOutputCaptureRe.MatchString(o.value):
				n.fetchedAny = true
				// curl -o "$t": the file "$t" names later holds the
				// download (guardWordKey).
				n.write(o, dir, fetched, false)
			case o.value != "" && o.value != "-":
				n.write(o, dir, fetched, false)
			}
		}
		urls := c.urls
		if prog == "curl" {
			urls = c.remoteURLs
		} else if c.explicit {
			urls = nil
		}
		for _, u := range urls {
			if u.unresolved {
				n.fetchedAny = true
				continue
			}
			names, deep := downloadNames(prog, u.value, c)
			if deep {
				n.fetchedAny = true
			}
			for _, name := range names {
				if strings.ContainsAny(name, "*?[") {
					n.fetchedAny = true
					continue
				}
				n.write(plainWord(name), dir, fetched, false)
			}
		}
	}
}

// copy records the names a program of guardCopiers writes: each holds
// what its source holds, a file the text wrote or the program at the
// source path, and a source on another machine (rsync HOST:PATH, scp
// HOST:PATH) is a download. A destination that may be a directory gets the
// name of the source inside it too.
func (n *guardNames) copy(prog string, args []shellToken, cwd string) {
	spec := guardCopiers[prog]
	var ops []shellToken
	target := shellToken{}
	hasTarget := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		v := a.value
		switch {
		case v == "--":
			ops = append(ops, args[i+1:]...)
			i = len(args)
		case spec.target && (v == "-t" || v == "--target-directory"):
			if i+1 < len(args) {
				target, hasTarget = args[i+1], true
			}
			i++
		case spec.target && strings.HasPrefix(v, "--target-directory="):
			target, hasTarget = plainWord(strings.TrimPrefix(v, "--target-directory=")), true
		case spec.vals[v]:
			i++
		case strings.HasPrefix(v, "-") && len(v) > 1 && !a.unresolved:
			if spec.target && strings.HasPrefix(v, "-t") && len(v) > 2 {
				target, hasTarget = plainWord(v[2:]), true
			}
		default:
			ops = append(ops, a)
		}
	}
	if len(ops) == 0 {
		return
	}
	srcs := ops
	if !hasTarget {
		if len(ops) == 1 {
			if prog != "ln" {
				return
			}
			// ln TARGET makes a link with the name of TARGET here.
			target = dotWord
		} else {
			target, srcs = ops[len(ops)-1], ops[:len(ops)-1]
		}
	}
	if target.unresolved || spec.remote && guardRemoteOperand(target.value) {
		return
	}
	for _, s := range srcs {
		f := n.source(prog, s, target, cwd)
		name := s.value
		if spec.remote && !s.unresolved && guardRemoteOperand(name) {
			f = guardFile{kind: guardFileFetched}
			name = strings.TrimPrefix(name, "rsync://")
			if _, p, ok := strings.Cut(name, ":"); ok {
				name = p
			}
		}
		if len(srcs) == 1 && !hasTarget {
			n.write(target, cwd, f, false)
		}
		if !s.unresolved {
			n.write(plainWord(path.Join(target.value, path.Base(name))), cwd, f, false)
		}
	}
}

// source is what a copy or a link of s holds.
func (n *guardNames) source(prog string, s, target shellToken, cwd string) guardFile {
	if s.unresolved {
		// cp "$t" b.sh after curl -o "$t": the file "$t" names
		// (guardWordKey).
		if f, ok := n.file(s, cwd); ok {
			return f
		}
		return guardFile{kind: guardFileUnknown}
	}
	p := s.value
	if prog == "ln" && !path.IsAbs(p) {
		// A relative link target is read from the directory of the link.
		dir := target.value
		if _, ok := n.files[guardNameKey(target.value, cwd)]; ok || !strings.HasSuffix(dir, "/") && dir != "." {
			dir = path.Dir(dir)
		}
		p = path.Join(dir, p)
	}
	if f, ok := n.file(plainWord(p), cwd); ok {
		return f
	}
	if !strings.Contains(p, "/") {
		p = "./" + p
	}
	return guardFile{kind: guardFileProgram, prog: p}
}

// hash records bash hash -p PATH NAME and zsh hash NAME=PATH; hash -r
// forgets them.
func (n *guardNames) hash(args []shellToken) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a.value == "-r":
			n.hashed = map[string]guardFile{}
		case a.value == "-p" && i+2 < len(args):
			p, name := args[i+1], args[i+2]
			i += 2
			if name.unresolved {
				continue
			}
			if p.unresolved {
				n.hashed[name.value] = guardFile{kind: guardFileUnknown}
			} else {
				n.hashed[name.value] = guardFile{kind: guardFileProgram, prog: p.value}
			}
		default:
			name, p, ok := strings.Cut(a.value, "=")
			if !ok || name == "" || strings.HasPrefix(name, "-") {
				continue
			}
			if a.unresolved {
				n.hashed[name] = guardFile{kind: guardFileUnknown}
			} else {
				n.hashed[name] = guardFile{kind: guardFileProgram, prog: p}
			}
		}
	}
}

// redirIn marks the standard input of a command fetched when a
// redirection reads it from a file a download or a decoder in the text
// wrote: sh < a.sh, sponge b.sh < a.sh, dd of=b.sh < a.sh.
func (n *guardNames) redirIn(toks []shellToken, cwd string, in *guardPipeIn) {
	if n == nil {
		return
	}
	for i, t := range toks {
		if t.kind != tokRedirRead || t.value != "<" || t.fd != "" && t.fd != "0" || i+1 >= len(toks) ||
			toks[i+1].kind != tokWord {
			continue
		}
		if f, ok := n.file(toks[i+1], cwd); ok && f.kind == guardFileFetched {
			in.piped, in.fetched = true, true
		}
	}
}

// recordRedirs records the files the redirections of a command write: the
// output of the command for standard output (> FILE, >> FILE, &> FILE),
// and text the guard cannot read for another descriptor.
func (n *guardNames) recordRedirs(toks []shellToken, cwd string, out guardStream) {
	for i, t := range toks {
		if t.kind != tokRedirWrite || i+1 >= len(toks) || toks[i+1].kind != tokWord {
			continue
		}
		f := guardStreamFile(out)
		if t.value == "<>" || t.fd != "" && t.fd != "1" && !strings.HasPrefix(t.value, "&") {
			f = guardFile{kind: guardFileUnknown}
		}
		n.write(toks[i+1], cwd, f, strings.HasSuffix(t.value, ">>"))
	}
}

// guardNamesMaxFind is the number of written files a find -exec command
// is checked with.
const guardNamesMaxFind = 16

// found returns the paths a find of the text can pass to -exec in place
// of {}: the files the text wrote, which the guard reads by name.
func (n *guardNames) found() []string {
	if n == nil {
		return nil
	}
	var out []string
	for k := range n.files {
		if len(out) == guardNamesMaxFind {
			break
		}
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// guardSetsPath reports whether the words assign PATH: before a command, alone
// or in a declaration (export PATH=…).
func guardSetsPath(words []shellToken) bool {
	for _, w := range words {
		if name, ok := guardAssignName(w); ok && name == "PATH" {
			return true
		}
	}
	return false
}
