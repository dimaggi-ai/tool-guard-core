package engine

import (
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Some environment variables and interpreter options name a file that a
// program loads and runs as code before its own work: bash reads BASH_ENV,
// sh -i reads ENV, zsh reads the startup files in ZDOTDIR, node loads the
// modules of --require and --import (on its command line or in
// NODE_OPTIONS), perl the modules of -M (or PERL5OPT), ruby the files of -r
// (or RUBYOPT), and the dynamic linker the libraries of LD_PRELOAD and
// LD_AUDIT. Such a file runs as `sh FILE` runs it: a file a download or a
// decoder in the same command wrote is denied, one the guard cannot read
// asks, and a shell file the guard can read is read as commands
// (guardLoader.judge). A module path (PYTHONPATH, PERL5LIB, RUBYLIB,
// NODE_PATH) that points at a directory a download wrote into asks.
//
// The variables are read where commandEnv is read (guardWords): before a
// command, in the words of a wrapper (env, sudo) and of a declaration
// (export, declare -x). A value that names a fetched file counts for any
// command, as a script may run one of the programs; a value the guard
// cannot read counts when the command is one of the programs that read the
// variable.

// guardLoadKind is how a program reads the value of a variable of
// guardLoadEnv.
type guardLoadKind int

const (
	// loadFile: a file.
	loadFile guardLoadKind = iota
	// loadList: files separated by ":" or white space (LD_PRELOAD).
	loadList
	// loadDir: a directory of startup files (ZDOTDIR).
	loadDir
	// loadOpts: options of the program of opts (NODE_OPTIONS).
	loadOpts
	// loadPath: directories separated by ":" in which the program finds
	// the modules a script imports.
	loadPath
)

// guardLoadVar is a variable of guardLoadEnv.
type guardLoadVar struct {
	kind guardLoadKind
	// sink is how the program runs the file it loads.
	sink guardNamedSink
	// progs are the programs that read the variable; every: every program
	// does (the dynamic linker reads LD_PRELOAD for any program).
	progs []string
	every bool
	// opts is the program whose options a loadOpts value holds.
	opts string
}

// guardNodeProgs are the programs that start node with NODE_OPTIONS.
var guardNodeProgs = []string{"node", "nodejs", "npm", "npx", "yarn", "pnpm", "bun", "tsx", "ts-node"}

// guardLoadEnv are the variables whose value names a file a program loads
// as code. PYTHONSTARTUP is read by an interactive python only, so a value
// the guard cannot read is left alone; a fetched file it names is still
// denied.
var guardLoadEnv = map[string]guardLoadVar{
	"BASH_ENV": {kind: loadFile, sink: guardSinkScript, progs: []string{"bash"}},
	"ENV": {kind: loadFile, sink: guardSinkScript,
		progs: []string{"sh", "bash", "dash", "ksh", "mksh", "ash", "posh", "yash", "busybox"}},
	"ZDOTDIR":               {kind: loadDir, sink: guardSinkScript, progs: []string{"zsh"}},
	"NODE_OPTIONS":          {kind: loadOpts, sink: guardSinkInterp, progs: guardNodeProgs, opts: "node"},
	"PERL5OPT":              {kind: loadOpts, sink: guardSinkInterp, progs: []string{"perl"}, opts: "perl"},
	"RUBYOPT":               {kind: loadOpts, sink: guardSinkInterp, progs: []string{"ruby", "irb", "bundle", "rake", "gem"}, opts: "ruby"},
	"LD_PRELOAD":            {kind: loadList, sink: guardSinkProgram, every: true},
	"LD_AUDIT":              {kind: loadList, sink: guardSinkProgram, every: true},
	"DYLD_INSERT_LIBRARIES": {kind: loadList, sink: guardSinkProgram, every: true},
	"PYTHONSTARTUP":         {kind: loadFile, sink: guardSinkInterp},
	"PERL5LIB":              {kind: loadPath},
	"PERLLIB":               {kind: loadPath},
	"PYTHONPATH":            {kind: loadPath},
	"RUBYLIB":               {kind: loadPath},
	"NODE_PATH":             {kind: loadPath},
	// The directories the dynamic linker finds the libraries of a program
	// in, before the system ones, and the Python home that holds the
	// standard library Python imports at start.
	"LD_LIBRARY_PATH":            {kind: loadPath},
	"DYLD_LIBRARY_PATH":          {kind: loadPath},
	"DYLD_FALLBACK_LIBRARY_PATH": {kind: loadPath},
	"DYLD_FRAMEWORK_PATH":        {kind: loadPath},
	"PYTHONHOME":                 {kind: loadPath},
	"PYTHONUSERBASE":             {kind: loadPath},
	"GEM_PATH":                   {kind: loadPath},
	"GEM_HOME":                   {kind: loadPath},
	"GOPATH":                     {kind: loadPath},
	"GIT_EXEC_PATH":              {kind: loadPath},
	"GIT_TEMPLATE_DIR":           {kind: loadPath},
}

// guardStartupNames are the startup files zsh reads from ZDOTDIR.
var guardStartupNames = []string{".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout"}

// guardLoader checks the files one command loads.
type guardLoader struct {
	n     *guardNames
	cwd   string
	depth int
	in    guardPipeIn
	res   *guardResult
	// prog is the program the command runs, "" for none; libs are the
	// module directories the assignments give (PERL5LIB, RUBYLIB), by
	// program.
	prog string
	libs map[string][]string
}

// guardLoads checks the files the command words rest load, run with the
// assignments env: the values of guardLoadEnv, and the options of a node,
// perl or ruby call that load a module before the script (node -r FILE,
// perl -MMOD, ruby -rFILE).
func guardLoads(env, rest []shellToken, cwd string, depth int, in guardPipeIn, res *guardResult) {
	if in.names == nil {
		return
	}
	l := &guardLoader{n: in.names, cwd: cwd, depth: depth, in: in, res: res, libs: map[string][]string{}}
	if len(rest) > 0 && !rest[0].unresolved {
		l.prog = filepath.Base(rest[0].value)
	}
	type assign struct {
		name string
		lv   guardLoadVar
		v    shellToken
	}
	var as []assign
	for _, w := range env {
		name, _, ok := strings.Cut(w.value, "=")
		if !ok || !guardIsName(name) {
			continue
		}
		lv, ok := guardLoadEnv[name]
		if !ok {
			continue
		}
		v, _ := guardWordAfter(w, name+"=")
		as = append(as, assign{name, lv, v})
		if lv.kind == loadPath && !v.unresolved {
			fam := map[string]string{"PERL5LIB": "perl", "PERLLIB": "perl", "RUBYLIB": "ruby"}[name]
			l.libs[fam] = append(l.libs[fam], strings.Split(v.value, ":")...)
		}
	}
	for _, a := range as {
		l.assign(a.name, a.lv, a.v)
	}
	if fam := guardLoadFamily(l.prog); fam != "" {
		refs, _ := guardOptLoads(fam, rest[1:], true)
		for _, r := range refs {
			l.ref(r, guardSinkInterp, r.opt)
		}
	}
	if len(rest) > 0 {
		l.startup(rest[1:])
	}
	// A wrapper that reads a startup file before the command it runs
	// (screen -c s.cfg CMD).
	prog := l.prog
	for i, w := range env {
		if p := filepath.Base(w.value); !w.unresolved && guardStartupOpts[p] != nil {
			l.prog = p
			l.startup(env[i+1:])
		}
	}
	l.prog = prog
}

// guardStartupOpts are the options whose value is a file a program reads
// at start as commands or as configuration that can run commands: the
// startup file of bash, of vim, of screen and of tmux, the configuration
// of ssh (ProxyCommand, LocalCommand), the filters of pandoc, the scripts
// of mpv, of gdb and of lldb, the program wget runs for a password, and the
// configuration git includes (git -c include.path=FILE, guardGitStartup).
var guardStartupOpts = map[string][]string{
	"bash": {"--rcfile", "--init-file"},
	"vim":  {"-u", "-S", "-U"}, "vi": {"-u", "-S", "-U"}, "nvim": {"-u", "-S"}, "view": {"-u", "-S"},
	"gvim": {"-u", "-S", "-U"}, "vimdiff": {"-u", "-S"}, "ex": {"-u", "-S"},
	"ssh": {"-F"}, "scp": {"-F"}, "sftp": {"-F"}, "screen": {"-c"}, "tmux": {"-f"},
	"emacs": {"-l", "--load"}, "pandoc": {"--filter", "-F", "--lua-filter", "-L"},
	"mpv": {"--script", "--include"}, "gdb": {"-x", "--command", "-ix", "--init-command"},
	"lldb": {"-s", "--source", "-S", "--source-before-file"}, "wget": {"--use-askpass", "--config"},
	"git": {"-c"},
}

// startup checks the files the options of guardStartupOpts name: a file a
// download or a decoder in the text wrote is denied, one the guard cannot
// read asks.
func (l *guardLoader) startup(args []shellToken) {
	opts := guardStartupOpts[l.prog]
	if opts == nil {
		return
	}
	for i := 0; i < len(args); i++ {
		w := args[i]
		if w.value == "--" {
			return
		}
		for _, opt := range opts {
			var v shellToken
			switch {
			case w.value == opt && i+1 < len(args):
				v = args[i+1]
			case strings.HasPrefix(opt, "--") && strings.HasPrefix(w.value, opt+"="):
				v, _ = guardWordAfter(w, opt+"=")
			default:
				continue
			}
			what := l.prog + " " + opt
			if l.prog == "git" {
				var ok bool
				if v, ok = guardGitStartup(v); !ok {
					break
				}
			}
			if f, ok := l.n.file(v, l.cwd); ok {
				switch f.kind {
				case guardFileFetched:
					l.res.raise(guardDeny, "the command makes a program read a startup or configuration file that a download or a decoder in the same command wrote ("+what+")")
				case guardFileUnknown:
					l.res.raise(guardAsk, "the command makes a program read a startup or configuration file that an earlier part of the command wrote, and the guard cannot read what it holds ("+what+")")
				}
			} else if !v.unresolved && v.value != "" && l.n.fetchedUnder(guardNameKey(v.value, l.cwd)) {
				l.res.raise(guardAsk, "the command makes a program read its startup files from a directory that a download or a decoder in the same command wrote into ("+what+")")
			}
			break
		}
	}
}

// guardGitStartup returns the file or directory a git -c KEY=VALUE names
// as code or configuration: VALUE for include.path, includeIf.….path and
// core.hooksPath.
func guardGitStartup(kv shellToken) (shellToken, bool) {
	key, _, ok := strings.Cut(kv.value, "=")
	if !ok {
		return shellToken{}, false
	}
	key = strings.ToLower(key)
	if !strings.HasSuffix(key, ".path") && key != "core.hookspath" {
		return shellToken{}, false
	}
	return guardWordAfter(kv, kv.value[:len(key)+1])
}

// guardLoadFamily is the interpreter whose load options guardOptLoads
// reads for the program prog, or "".
func guardLoadFamily(prog string) string {
	switch prog {
	case "node", "nodejs":
		return "node"
	case "perl":
		return "perl"
	case "ruby":
		return "ruby"
	}
	return ""
}

// reads reports whether the command's program reads the variable lv.
func (l *guardLoader) reads(lv guardLoadVar) bool {
	return lv.every && l.prog != "" || slices.Contains(lv.progs, l.prog)
}

// unread asks for a value of the variable name the guard cannot read,
// when the command's program reads it.
func (l *guardLoader) unread(name string, lv guardLoadVar) {
	if l.reads(lv) {
		l.res.raise(guardAsk, "the command gives "+l.prog+" a file to load as code in "+name+
			", and the guard cannot read its value")
	}
}

// assign checks the value v of the variable name of guardLoadEnv.
func (l *guardLoader) assign(name string, lv guardLoadVar, v shellToken) {
	what := "the variable " + name
	if v.unresolved {
		// "$t" names the file the text wrote at "$t" (guardWordKey).
		if f, ok := l.n.file(v, l.cwd); ok && (lv.kind == loadFile || lv.kind == loadList) {
			l.judge(f, lv.sink, what)
			return
		}
		// The value the variable had before ($LD_PRELOAD:./x.so) is the
		// environment's, which no reader of the command text sees.
		var ok bool
		if v, ok = guardLoadOwnValue(name, v); !ok {
			if lv.kind == loadDir {
				l.dir(v, what)
				return
			}
			if lv.kind != loadPath && (lv.kind != loadFile || lv.progs != nil || lv.every) {
				l.unread(name, lv)
			}
			return
		}
	}
	switch lv.kind {
	case loadFile:
		if v.value != "" {
			l.path(v, lv.sink, what)
		}
	case loadList:
		for _, p := range strings.FieldsFunc(v.value, func(r rune) bool { return r == ':' || r == ' ' || r == '\t' }) {
			l.path(plainWord(p), lv.sink, what)
		}
	case loadDir:
		if v.value != "" {
			l.dir(v, what)
		}
	case loadOpts:
		refs, ok := guardOptLoads(lv.opts, gitSplitCmdline(v.value), false)
		if !ok {
			l.unread(name, lv)
		}
		for _, r := range refs {
			l.ref(r, lv.sink, what)
		}
	case loadPath:
		for _, d := range strings.Split(v.value, ":") {
			if d == "" {
				continue
			}
			if l.n.fetchedUnder(guardNameKey(d, l.cwd)) || l.n.fetchedAny && !rootedWord(d) {
				l.res.raise(guardAsk, "the command points "+what+" at a directory that a download or a decoder "+
					"in the same command wrote into, so a module the program imports may be downloaded code")
				return
			}
		}
	}
}

// guardLoadOwnValue removes from the value v of the variable name the
// expansions of name itself ($NAME, ${NAME}), which add the value the
// variable had before. ok is false when the rest still holds an expansion
// the guard cannot read.
func guardLoadOwnValue(name string, v shellToken) (shellToken, bool) {
	raw := v.raw
	if raw == "" {
		return v, false
	}
	raw = strings.ReplaceAll(raw, "${"+name+"}", "")
	for {
		i := strings.Index(raw, "$"+name)
		if i < 0 {
			break
		}
		j := i + 1 + len(name)
		if j < len(raw) && perlIdent(raw[j]) {
			return v, false
		}
		raw = raw[:i] + raw[j:]
	}
	if strings.ContainsAny(raw, "$`") {
		return v, false
	}
	var words []shellToken
	for _, t := range tokenizeShell(raw) {
		if t.kind == tokWord {
			words = append(words, t)
		}
	}
	switch {
	case len(words) == 0:
		return plainWord(""), true
	case len(words) == 1 && !words[0].unresolved:
		return plainWord(words[0].value), true
	}
	return v, false
}

// path checks a file a program loads, named by the word w.
func (l *guardLoader) path(w shellToken, sink guardNamedSink, what string) {
	if f, ok := l.n.file(w, l.cwd); ok {
		l.judge(f, sink, what)
		return
	}
	if l.n.fetchedAny && !w.unresolved && !rootedWord(w.value) && !strings.HasPrefix(w.value, "~") {
		l.res.raise(guardAsk, "the command makes a program load a file ("+what+
			") that a download or a decoder in the same command may have written")
	}
}

// dir checks the startup files zsh reads from the directory w.
func (l *guardLoader) dir(w shellToken, what string) {
	for _, name := range guardStartupNames {
		t := shellToken{kind: tokWord, value: w.value + "/" + name, raw: w.raw + "/" + name, unresolved: w.unresolved}
		if f, ok := l.n.file(t, l.cwd); ok {
			l.judge(f, guardSinkScript, what)
		}
	}
}

// ref checks a module an option loads: the first of its candidate files
// the text wrote.
func (l *guardLoader) ref(r guardLoadRef, sink guardNamedSink, what string) {
	if r.unread {
		if l.prog != "" {
			l.res.raise(guardAsk, "the command makes "+l.prog+" load code the guard cannot read ("+what+")")
		}
		return
	}
	dirs := []string{"."}
	if r.lib != "" {
		dirs = append(append(dirs, r.dirs...), l.libs[r.lib]...)
	}
	for _, d := range dirs {
		for _, c := range r.files {
			p := c
			if r.lib != "" && !rootedWord(c) {
				p = path.Join(d, c)
			}
			if f, ok := l.n.file(plainWord(p), l.cwd); ok {
				l.judge(f, sink, what)
				return
			}
		}
		if r.lib == "" {
			break
		}
	}
}

// judge raises the verdict for a loaded file f that the text wrote.
func (l *guardLoader) judge(f guardFile, sink guardNamedSink, what string) {
	switch {
	case f.kind == guardFileFetched:
		l.res.raise(guardDeny, "the command makes a program load a file that a download or a decoder in the same command wrote ("+what+")")
	case f.kind == guardFileUnknown && sink != guardSinkInterp:
		l.res.raise(guardAsk, "the command makes a program load a file that an earlier part of the command wrote, and the guard cannot read what it holds ("+what+")")
	case f.kind == guardFileText && sink == guardSinkScript && guardShellScript(f.text):
		r := guardTextIn(f.text, l.cwd, l.depth+1, guardStream{}, l.in.vars, l.n)
		l.res.raise(r.verdict, r.reason)
	}
}

// guardLoadRef is a module a load option names: the files it may be
// (files), searched in the working directory, dirs and the module path of
// lib when lib is set; unread when the guard cannot read the value or the
// value is inline code (node --import=data:…).
type guardLoadRef struct {
	files  []string
	dirs   []string
	lib    string
	opt    string
	unread bool
}

// guardOptLoads reads the options of node, perl or ruby (fam) that load a
// module: node -r/--require, --import, --loader and --experimental-loader;
// perl -M, -m and -d:MOD (a file under the -I directories and PERL5LIB);
// ruby -r (a file, or a feature under the -I directories and RUBYLIB).
// argv: the words are a command line, read up to the script. ok is false
// when a word holds an expansion the guard cannot read.
func guardOptLoads(fam string, words []shellToken, argv bool) (refs []guardLoadRef, ok bool) {
	ok = true
	var dirs []string
	valueOpts := guardInterpArgOpts[fam]
	codeOpts := guardInterpCodeOpts[fam]
	value := func(i *int, w string, opt string) (string, bool) {
		if rest, found := strings.CutPrefix(w, opt+"="); found && strings.HasPrefix(opt, "--") {
			return rest, true
		}
		if w == opt {
			*i++
			if *i < len(words) {
				return words[*i].value, !words[*i].unresolved
			}
			return "", false
		}
		if !strings.HasPrefix(opt, "--") && len(w) > len(opt) && strings.HasPrefix(w, opt) {
			return w[len(opt):], true
		}
		return "", false
	}
	for i := 0; i < len(words); i++ {
		w := words[i].value
		if words[i].unresolved {
			ok = false
			if argv && !strings.HasPrefix(w, "-") {
				return refs, ok
			}
			continue
		}
		if argv && (w == "--" || w == "-" || !strings.HasPrefix(w, "-")) {
			return refs, ok
		}
		switch fam {
		case "node":
			matched := false
			for _, opt := range []string{"--require", "-r", "--import", "--loader", "--experimental-loader"} {
				v, found := value(&i, w, opt)
				if !found {
					continue
				}
				matched = true
				refs = append(refs, guardNodeRef(v, opt))
				break
			}
			if !matched && (valueOpts[w] || codeOpts[w]) {
				i++
			}
		case "perl":
			switch {
			case strings.HasPrefix(w, "-M") || strings.HasPrefix(w, "-m"):
				v, _ := value(&i, w, w[:2])
				mod, _, _ := strings.Cut(strings.TrimPrefix(v, "-"), "=")
				mod, _, _ = strings.Cut(mod, " ")
				if mod != "" {
					refs = append(refs, guardLoadRef{files: []string{strings.ReplaceAll(mod, "::", "/") + ".pm"},
						dirs: slices.Clone(dirs), lib: "perl", opt: "perl " + w[:2]})
				}
			case strings.HasPrefix(w, "-d:"):
				mod, _, _ := strings.Cut(w[3:], "=")
				refs = append(refs, guardLoadRef{files: []string{"Devel/" + strings.ReplaceAll(mod, "::", "/") + ".pm"},
					dirs: slices.Clone(dirs), lib: "perl", opt: "perl -d:"})
			case strings.HasPrefix(w, "-I"):
				if v, found := value(&i, w, "-I"); found {
					dirs = append(dirs, v)
				}
			case codeOpts[w] || !strings.HasPrefix(w, "--") && len(w) > 2 && strings.ContainsAny(w[len(w)-1:], "eE"):
				i++ // -e CODE, -ne CODE
			}
		case "ruby":
			switch {
			case strings.HasPrefix(w, "-r"):
				if v, found := value(&i, w, "-r"); found && v != "" {
					refs = append(refs, guardLoadRef{files: []string{v, v + ".rb", v + ".so"},
						dirs: slices.Clone(dirs), lib: "ruby", opt: "ruby -r"})
				}
			case strings.HasPrefix(w, "-I"):
				if v, found := value(&i, w, "-I"); found {
					dirs = append(dirs, v)
				}
			case valueOpts[w] || codeOpts[w]:
				i++
			}
		}
	}
	return refs, ok
}

// guardNodeRef is the module a node load option opt names: a path, a
// file: URL, or a package under node_modules. A data: URL is inline code.
func guardNodeRef(v, opt string) guardLoadRef {
	r := guardLoadRef{opt: "node " + opt}
	if strings.HasPrefix(v, "data:") {
		r.unread = true
		return r
	}
	v = strings.TrimPrefix(v, "file://")
	if v == "" {
		return r
	}
	r.files = []string{v, v + ".js", v + ".cjs", v + ".mjs"}
	if !strings.HasPrefix(v, ".") && !rootedWord(v) {
		r.files = append(r.files, "node_modules/"+v, "node_modules/"+v+".js", "node_modules/"+v+"/index.js")
	}
	return r
}

// fetchedUnder reports whether the text wrote a fetched file inside the
// directory with the key dir.
func (n *guardNames) fetchedUnder(dir string) bool {
	prefix := path.Clean(dir) + "/"
	for k, f := range n.files {
		if f.kind == guardFileFetched && strings.HasPrefix(k, prefix) {
			return true
		}
	}
	for _, p := range n.prefixes {
		if p.f.kind == guardFileFetched && strings.HasPrefix(p.prefix, prefix) {
			return true
		}
	}
	return false
}
