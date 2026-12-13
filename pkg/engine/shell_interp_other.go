package engine

import (
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Inline code of the script languages besides the ones with a reader of
// their own (shell_interp_code.go, luaTexts, tclScriptTexts): R and Rscript
// -e, julia -e, osascript -e (AppleScript and JavaScript), groovy -e, scala
// -e, amm -c, nim -e, elixir -e, swift -e and raku -e. One reader reads them
// all, with a table of the names that start a process in each language:
//
//   - a call of such a name whose arguments are strings, or lists of them,
//     runs that text (one string) or those words (more than one); the guard
//     reads it as it reads sh -c TEXT;
//   - a call whose arguments hold anything else (a variable, an
//     interpolated string, a concatenation with a variable, another call)
//     runs a command the guard cannot read; each string in it is still read
//     as a command, so one the guard denies is denied;
//   - a name that runs code given as text (eval) reads a string as code of
//     the same language;
//   - a name that starts a process used as a value (handed to another
//     function, or named in a string given to one that looks it up) is a
//     call the guard cannot read;
//   - code that names the home directory and writes a file, uses the
//     network or starts a process builds a path the protected-path check
//     cannot read, as guardInlineHome reports for the other languages.
//
// A julia command literal (`…`) is a command: it is read wherever it is.

// otherLang is what the reader knows of one language.
type otherLang struct {
	lex codeLang
	// concat is the operator that joins strings, for strings joined with
	// strings alone.
	concat string
	// run: names that start a process. A name with a dot matches the end
	// of a dotted name (System.cmd); one with spaces matches names in a
	// row (do shell script).
	run []string
	// eval: names that run code given as text; load: names that run the
	// code of a file (source, include), which ask for a URL or a computed
	// name.
	eval, load []string
	// recv: methods that start the process their receiver describes
	// ("ls".execute(), Seq("ls").!). launch: methods that start a process
	// object (pb.start()), read when the code names a process type of
	// procTypes.
	recv, launch, procTypes []string
	// prefixes: names that make the string after them interpolate (s"…").
	prefixes []string
	// pipes: # joins processes (scala "a" #| "b"), which the reader does
	// not read.
	pipes bool
	// ccall: julia ccall, a call of a C function by its name.
	ccall bool
	// post marks the strings that interpolate in a way the lexer does not
	// see.
	post func(code string, toks []codeTok)
}

// otherIndirect are the functions that look a function up by its name: a
// string or symbol naming a process function given to one is a call the
// guard cannot read.
var otherIndirect = []string{"do.call", "match.fun", "get", "get0", "getFunction", "mget", "getfield",
	"getproperty", "Symbol", "invoke", "invokelatest", "invokeMethod", "apply", "send", "public_send",
	"method", "getMethod", "funcall", "lookup"}

// otherConsts are the names a process call takes besides the command: types
// (julia ccall), constants, Groovy "as String[]" and the AppleScript
// parameters of do shell script.
var otherConsts = map[string]bool{"TRUE": true, "FALSE": true, "T": true, "F": true, "true": true, "false": true,
	"nil": true, "NULL": true, "NA": true, "nothing": true, "None": true, "missing": true, "as": true,
	"String": true, "Cint": true, "Cstring": true, "Cvoid": true, "Cchar": true, "Ptr": true, "UInt8": true,
	"Int": true, "Int32": true, "Int64": true, "Any": true, "Nothing": true, "new": true,
	"with": true, "without": true, "administrator": true, "privileges": true}

// otherLists are the names that build a list of their arguments.
var otherLists = map[string]bool{"c": true, "list": true, "vector": true, "character": true, "Array": true,
	"arrayOf": true, "listOf": true, "mutableListOf": true, "List": true, "Seq": true, "Vector": true,
	"Cmd": true, "tuple": true, "Tuple": true, "setOf": true}

// otherCmdKeys are the argument names that hold the command or its words;
// other named arguments (intern=TRUE, stdout:) do not change what runs.
var otherCmdKeys = map[string]bool{"command": true, "cmd": true, "args": true, "arguments": true, "argv": true,
	"launchPath": true, "executableURL": true, "executable": true, "program": true}

// otherExecSyms are the C functions that run a command: a julia ccall of
// system or popen runs its string; one of the others is unread.
var otherExecSyms = map[string]bool{"system": true, "popen": true, "execv": true, "execvp": true, "execve": true,
	"execl": true, "execlp": true, "execle": true, "posix_spawn": true, "posix_spawnp": true, "dlsym": true}

var otherLangs = map[string]*otherLang{
	"r": {lex: codeLang{hash: true, escSingle: true},
		run: []string{"system", "system2", "shell", "shell.exec", "pipe", "processx::run", "exec_wait",
			"exec_background", "exec_internal", "process$new", "sys::exec_wait"},
		eval: []string{"eval", "evalq", "parse", "str2lang", "str2expression"},
		load: []string{"source", "sys.source"}},
	"julia": {lex: codeLang{hash: true, interp: "$", tick: 'x', escSingle: true}, concat: "*", ccall: true,
		run:  []string{"run", "success", "pipeline"},
		eval: []string{"eval", "Meta.parse", "include_string", "evalfile"},
		load: []string{"include"}},
	"osa": {lex: codeLang{tick: 's', escSingle: true}, concat: "&",
		run: []string{"do shell script", "do script", "system", "popen", "doShellScript", "doScript",
			"NSTask", "launchedTaskWithLaunchPathArguments", "execve", "execv", "execvp"},
		eval: []string{"run script", "eval"},
		load: []string{"load script"}, launch: []string{"launch", "launchAndReturnError"},
		procTypes: []string{"NSTask"}},
	"groovy": {lex: codeLang{slash: true, block: true, interp: "$", escSingle: true}, concat: "+",
		run:  []string{"exec", "ProcessBuilder", "Runtime.exec"},
		eval: []string{"evaluate", "Eval.me", "Eval.x", "Eval.xy", "Eval.xyz"},
		recv: []string{"execute"}, launch: []string{"start", "command"},
		procTypes: []string{"ProcessBuilder", "Process"}},
	"scala": {lex: codeLang{slash: true, block: true, escSingle: true}, concat: "+", pipes: true,
		run:  []string{"Process", "proc", "ProcessBuilder", "exec"},
		eval: []string{"eval"},
		recv: []string{"!", "!!", "lazyLines", "lazyLines_!", "run", "call", "spawn"}, launch: []string{"start"},
		procTypes: []string{"ProcessBuilder"}, prefixes: []string{"s", "f", "raw"}},
	"nim": {lex: codeLang{hash: true, escSingle: true},
		run: []string{"exec", "execCmd", "execCmdEx", "execShellCmd", "execProcess", "startProcess", "gorge",
			"gorgeEx", "staticExec", "selfExec"},
		prefixes: []string{"fmt"}},
	"elixir": {lex: codeLang{hash: true, interp: "#{", escSingle: true},
		run:  []string{"System.cmd", "System.shell", "os.cmd", "Port.open", "open_port"},
		eval: []string{"Code.eval_string", "Code.eval_quoted", "Code.compile_string", "Code.string_to_quoted"},
		load: []string{"Code.require_file", "Code.eval_file", "Code.compile_file"},
		post: func(_ string, toks []codeTok) {
			for k := range toks {
				if toks[k].kind == 's' && strings.Contains(toks[k].val, "#{") {
					toks[k].lit = false // 'charlist #{x}' interpolates too
				}
			}
		}},
	"swift": {lex: codeLang{slash: true, block: true, escSingle: true}, concat: "+",
		run: []string{"Process", "NSTask", "launchedProcess", "system", "popen", "posix_spawn", "posix_spawnp",
			"execv", "execve", "execvp", "execl"},
		launch: []string{"run", "launch", "resume"}, procTypes: []string{"Process", "NSTask"},
		post: func(code string, toks []codeTok) {
			if !strings.Contains(code, `\(`) {
				return
			}
			for k := range toks {
				if toks[k].kind == 's' {
					toks[k].lit = false // "\(x)" interpolates
				}
			}
		}},
	"raku": {lex: codeLang{hash: true, interp: "$"}, concat: "~",
		run:  []string{"shell", "run", "qx", "qqx", "Proc::Async", "Proc::Async.new", "Proc.new", "spawn"},
		eval: []string{"EVAL"}, load: []string{"EVALFILE", "require"},
		post: func(_ string, toks []codeTok) {
			for k := range toks {
				if toks[k].kind == 's' && toks[k].q == '"' && strings.ContainsAny(toks[k].val, "{@&") {
					toks[k].lit = false // "{code}", "@list[]" and "&f()" interpolate
				}
			}
		}},
}

// otherInterp is an interpreter whose inline code the reader reads: its
// language and the options whose value is code.
type otherInterp struct {
	lang string
	code []string
}

var otherInterps = map[string]otherInterp{
	"Rscript": {"r", []string{"-e"}}, "R": {"r", []string{"-e"}},
	"julia":     {"julia", []string{"-e", "--eval", "-E", "--print"}},
	"osascript": {"osa", []string{"-e"}},
	"groovy":    {"groovy", []string{"-e"}},
	"scala":     {"scala", []string{"-e"}}, "amm": {"scala", []string{"-c", "--code"}},
	"nim":    {"nim", []string{"-e", "--eval"}},
	"elixir": {"elixir", []string{"-e", "--eval"}},
	"swift":  {"swift", []string{"-e"}},
	"raku":   {"raku", []string{"-e"}}, "perl6": {"raku", []string{"-e"}}, "rakudo": {"raku", []string{"-e"}},
}

func init() {
	for prog, oi := range otherInterps {
		read := otherCodeTexts(otherLangs[oi.lang])
		wrapperSpecs[prog] = wrapperSpec{noCmd: true, whole: true, rest: otherCodeRest(oi.code, read)}
	}
}

// otherCodeRest finds the code options of an interpreter call: OPT CODE,
// OPT=CODE, OPT:CODE (nim) and -eCODE. The words after "--" or --args are
// the script's.
func otherCodeRest(opts []string, read wrapperReader) func(argv []string, j int) []wrapperText {
	return func(argv []string, j int) []wrapperText {
		var out []wrapperText
		for i := j; i < len(argv); i++ {
			a := argv[i]
			if a == "--" || a == "--args" {
				break
			}
			for _, o := range opts {
				t := wrapperText{i: i, read: read, opt: o}
				switch {
				case a == o:
					if i+1 >= len(argv) {
						continue
					}
					i++
					t.i = i
				case strings.HasPrefix(a, o+"=") || strings.HasPrefix(a, o+":"):
					t.off = len(o) + 1
				case len(o) == 2 && len(a) > 2 && strings.HasPrefix(a, o) && !strings.HasPrefix(a, "--"):
					t.off = 2
				default:
					continue
				}
				out = append(out, t)
				break
			}
		}
		return out
	}
}

// otherRisk returns, for each language, a pattern of its names that start
// a process or run code, for code the lexer cannot split into tokens.
var otherRisk = sync.OnceValue(func() map[*otherLang]*regexp.Regexp {
	m := map[*otherLang]*regexp.Regexp{}
	for _, l := range otherLangs {
		alts := []string{`\bccall\b`}
		for _, n := range slices.Concat(l.run, l.eval, l.load, l.recv, l.launch) {
			parts := strings.FieldsFunc(n, func(c rune) bool { return c == '.' || c == ':' || c == '$' || c == ' ' })
			if len(parts) == 0 {
				continue
			}
			last := parts[len(parts)-1]
			if codeIdentStart(last[0]) {
				alts = append(alts, `\b`+regexp.QuoteMeta(last)+`\b`)
			} else {
				alts = append(alts, regexp.QuoteMeta(last))
			}
		}
		m[l] = regexp.MustCompile(strings.Join(alts, "|"))
	}
	return m
})

// otherHomeRe matches the home directory names of these languages that
// homeSourceRe does not: elixir System.user_home and get_env, the JVM
// user.home property, raku $*HOME and %*ENV, swift homeDirectory, the
// AppleScript home folder and R path.expand.
var otherHomeRe = lazyRegexp(`(?i)\buser_home\b|\bget_env\b[^;\n]{0,16}?\bHOME\b|\buser\.home\b|\$\*HOME\b|%\*ENV\b|homedirectory|\bhome folder\b|\bpath\.expand\b`)

// otherSinkRe matches code of these languages that writes, moves or removes
// a file or uses the network.
var otherSinkRe = lazyRegexp(`\b(?:writeLines|writeBin|writeChar|write|cat\s*\([^;\n]*\bfile\s*=|file\.(?:copy|rename|remove|create|append|symlink|link)|unlink|saveRDS|save|sink|download\.file|download|dir\.create|cp|mv|rm|touch|mkpath|mkdir|symlink|spurt|writeFile|copyFile|moveFile|removeFile|createFile|FileManager|Files|withWriter|newWriter|append|delete|renameTo|url|URL|URLSession|HTTP\w*|Socket|httpc|HTTPoison|Req|fetch|open for access)\b|\.text\s*=|<<`)

// otherCodeTexts returns the reader of the code of the language l.
func otherCodeTexts(l *otherLang) wrapperReader {
	return func(ws []string) ([]string, bool) {
		code := strings.Join(ws, "\n")
		r := otherReader{codeReader: codeReader{ok: true}, l: l}
		toks, ok := codeLex(code, l.lex)
		if !ok {
			r.ok = !otherRisk()[l].MatchString(code)
		} else {
			r.read(code, toks, 0)
		}
		home := inlineHomeSource(code) || otherHomeRe.MatchString(code)
		if home && (r.calls > 0 || inlineWriteRe.MatchString(code) || inlineNetRe.MatchString(code) ||
			otherSinkRe.MatchString(code)) {
			r.unread()
		}
		return r.texts, r.ok
	}
}

// otherReader reads code of one language for the commands it runs.
type otherReader struct {
	codeReader
	l *otherLang
	// calls counts the process calls the code makes.
	calls int
}

func otherAt(toks []codeTok, k int) codeTok {
	if k >= 0 && k < len(toks) {
		return toks[k]
	}
	return codeTok{kind: 'e'}
}

func otherIsP(toks []codeTok, k int, v string) bool {
	t := otherAt(toks, k)
	return t.kind == 'p' && t.val == v
}

// otherSep reports whether toks[k] joins the parts of a dotted name.
func otherSep(toks []codeTok, k int) bool {
	t := otherAt(toks, k)
	return t.kind == 'p' && (t.val == "." || t.val == "::" || t.val == "$" || t.val == ":")
}

func (r *otherReader) read(code string, toks []codeTok, depth int) {
	if depth > 4 {
		r.unread()
		return
	}
	l := r.l
	for k := range toks {
		if toks[k].kind == 'w' && slices.Contains(l.prefixes, toks[k].val) && k+1 < len(toks) && toks[k+1].kind == 's' {
			toks[k+1].lit = false
		}
	}
	if l.post != nil {
		l.post(code, toks)
	}
	at := func(k int) codeTok { return otherAt(toks, k) }
	isP := func(k int, v string) bool { return otherIsP(toks, k, v) }
	procs := false
	for _, t := range toks {
		procs = procs || t.kind == 'w' && slices.Contains(l.procTypes, t.val)
	}
	for k := 0; k < len(toks); k++ {
		t := toks[k]
		switch {
		case t.kind == 'x':
			// A julia command literal.
			r.calls++
			r.add(t.val, t.lit)
			continue
		case t.kind == 'p' && t.val == "#" && l.pipes:
			r.unread() // "a" #| "b"
			continue
		case t.kind == 'p' && t.val == "!" && slices.Contains(l.recv, "!"):
			// scala "ls".! and "ls".!!, and the postfix "ls" !
			switch {
			case isP(k-1, "."):
				r.calls++
				r.receiver(toks, k-2)
			case isP(k-1, "!"):
			case k > 0 && (at(k-1).kind == 's' || isP(k-1, ")")) && (at(k+1).kind == 'e' || at(k+1).nl || isP(k+1, "!") || isP(k+1, ";") || isP(k+1, ")")):
				r.calls++
				r.receiver(toks, k-1)
			}
			continue
		case t.kind == 's' && isP(k-1, ".") && (r.names(t.val) || slices.Contains(l.launch, t.val)):
			// groovy "cmd"."execute"(): a method named by a string.
			r.calls++
			r.unread()
			continue
		case t.kind != 'w':
			continue
		}
		if isP(k-1, "&") && isP(k-2, ".") && (r.names(t.val) || slices.Contains(l.launch, t.val)) {
			// groovy "cmd".&execute: a method reference called later.
			r.calls++
			r.unread()
			continue
		}
		// The name ends at its last part: system.time is not system.
		if otherSep(toks, k+1) && at(k+2).kind == 'w' {
			continue
		}
		name := t.val
		for j := k; otherSep(toks, j-1) && at(j-2).kind == 'w'; j -= 2 {
			name = at(j-2).val + toks[j-1].val + name
		}
		if isP(k+1, "=") || slices.Contains([]string{"def", "function", "fun", "func", "proc", "sub", "method"}, at(k-1).val) {
			continue // the name assigned or defined
		}
		end := k
		switch {
		case l.ccall && (t.val == "ccall" || t.val == "@ccall"):
			r.calls++
			r.ccall(toks, k)
		case otherNameIn(l.run, toks, k, &end):
			r.calls++
			if isP(k-1, ".") && slices.Contains(l.recv, t.val) && !isP(k+1, "(") {
				r.receiver(toks, k-2)
				continue
			}
			r.call(toks, end)
		case slices.Contains(l.recv, t.val) && isP(k-1, "."):
			r.calls++
			r.receiver(toks, k-2)
		case procs && slices.Contains(l.launch, t.val) && isP(k-1, "."):
			r.calls++
			r.receiver(toks, k-2)
		case otherNameIn(l.eval, toks, k, &end):
			args, ok := r.args(toks, end)
			if !ok || len(args) != 1 || args[0].kind != 's' || !args[0].lit {
				r.unread()
				continue
			}
			inner, lexOK := codeLex(args[0].strs[0], l.lex)
			if !lexOK {
				r.unread()
				continue
			}
			r.read(args[0].strs[0], inner, depth+1)
		case otherNameIn(l.load, toks, k, &end):
			args, ok := r.args(toks, end)
			if !ok || len(args) == 0 || args[0].kind != 's' || !args[0].lit || strings.Contains(args[0].strs[0], "://") {
				r.unread()
			}
		case slices.Contains(otherIndirect, name) || slices.Contains(otherIndirect, t.val):
			if !isP(k+1, "(") {
				continue
			}
			args, _, ok := codeArgs(toks, k+1, l.concat)
			if !ok {
				r.unread()
				continue
			}
			for _, a := range args {
				for _, u := range a.toks {
					if (u.kind == 's' || u.kind == 'w') && r.names(u.val) {
						r.unread() // do.call("system", …)
					}
				}
			}
		}
	}
}

// ccall reads a julia ccall at toks[k]: ccall(:system, Cint, (Cstring,),
// "cmd"), ccall((:system, "libc"), …) or @ccall system("cmd"::Cstring).
func (r *otherReader) ccall(toks []codeTok, k int) {
	if otherAt(toks, k+1).kind == 'w' {
		// @ccall f(args)
		fn := toks[k+1].val
		if !otherExecSyms[fn] {
			return
		}
		args, ok := r.args(toks, k+1)
		if !ok || fn != "system" && fn != "popen" {
			r.unread()
			return
		}
		r.run(args)
		return
	}
	args, ok := r.args(toks, k)
	if !ok || len(args) == 0 {
		r.unread()
		return
	}
	// The function: a symbol or a string, alone or first in a tuple.
	fn := ""
	ts := args[0].toks
	for len(ts) > 0 && otherIsP(ts, 0, "(") {
		ts = ts[1:]
	}
	switch {
	case len(ts) >= 2 && otherIsP(ts, 0, ":") && ts[1].kind == 'w':
		fn = ts[1].val
	case len(ts) >= 1 && ts[0].kind == 's' && ts[0].lit:
		fn = ts[0].val
	default:
		r.unread() // a function chosen at run time
		return
	}
	if !otherExecSyms[fn] {
		return
	}
	if fn != "system" && fn != "popen" {
		r.unread()
		return
	}
	r.run(args[1:])
}

// names reports whether v is a name of l that starts a process or runs
// code.
func (r *otherReader) names(v string) bool {
	if v == "ccall" && r.l.ccall {
		return true
	}
	for _, n := range slices.Concat(r.l.run, r.l.eval, r.l.recv) {
		if n == v || strings.HasSuffix(n, "."+v) || strings.HasSuffix(n, ":"+v) || strings.HasSuffix(n, "$"+v) {
			return true
		}
	}
	return false
}

// otherNameIn reports whether the name at toks[k] is one of names, read
// with the dotted parts before it (System.cmd) or the names after it (do
// shell script). end is set to the index of its last token.
func otherNameIn(names []string, toks []codeTok, k int, end *int) bool {
	for _, n := range names {
		if toks[k].val == n {
			*end = k
			return true
		}
		if words := strings.Fields(n); len(words) > 1 {
			if k+len(words) > len(toks) {
				continue
			}
			match := true
			for i, w := range words {
				if toks[k+i].kind != 'w' || toks[k+i].val != w {
					match = false
					break
				}
			}
			if match {
				*end = k + len(words) - 1
				return true
			}
			continue
		}
		parts := strings.FieldsFunc(n, func(c rune) bool { return c == '.' || c == ':' || c == '$' })
		// The parts before the last must precede it, each after a
		// separator.
		match := len(parts) > 1
		j := k
		for i := len(parts) - 1; match && i >= 0; i-- {
			if j < 0 || toks[j].kind != 'w' || toks[j].val != parts[i] {
				match = false
				break
			}
			if i > 0 {
				if !otherSep(toks, j-1) {
					match = false
					break
				}
				j -= 2
			}
		}
		if match {
			*end = k
			return true
		}
	}
	return false
}

// args reads the arguments of the call of the name whose last token is
// toks[k]: in parentheses, or written after it (shell "ls").
func (r *otherReader) args(toks []codeTok, k int) ([]codeArg, bool) {
	next := k + 1
	if next >= len(toks) {
		return nil, false
	}
	t := toks[next]
	if t.kind == 'p' && t.val != "(" && t.val != "[" || t.nl {
		return nil, false // the name used as a value
	}
	args, _, ok := codeArgs(toks, next, r.l.concat)
	return args, ok
}

// call reads the call of a process name whose last token is toks[k].
func (r *otherReader) call(toks []codeTok, k int) {
	args, ok := r.args(toks, k)
	if !ok {
		r.unread()
		return
	}
	r.run(args)
}

// run records what a process call with the arguments args runs.
func (r *otherReader) run(args []codeArg) {
	var words, pieces []string
	lit, all, cmd := true, true, false
	for _, a := range args {
		if a.key != "" && !otherCmdKeys[a.key] {
			continue
		}
		switch a.kind {
		case 's', 'l':
			words = append(words, a.strs...)
			lit = lit && a.lit
			continue
		}
		ws, isCmd, ok := otherWords(a.toks)
		cmd = cmd || isCmd
		for _, u := range a.toks {
			if u.kind == 's' {
				pieces = append(pieces, u.val)
			}
		}
		if !ok {
			all = false
			continue
		}
		words = append(words, ws...)
	}
	switch {
	case !all || !lit:
		r.unread()
		r.texts = append(append(r.texts, pieces...), words...)
	case len(words) == 1:
		r.add(words[0], true)
	case len(words) > 1:
		r.argv(words)
	case !cmd:
		r.unread() // no command the guard can see
	}
}

// otherWords reads the words of an argument made of strings, lists of
// them, and the types and constants of otherConsts. isCmd reports a julia
// command literal, read on its own. ok is false for anything else.
func otherWords(ts []codeTok) (words []string, isCmd, ok bool) {
	key := func(k int) bool {
		u := otherAt(ts, k+1)
		return u.kind == 'p' && (u.val == ":" || u.val == "=" || u.val == "=>")
	}
	for k, t := range ts {
		switch t.kind {
		case 's':
			if key(k) {
				continue
			}
			if !t.lit {
				return nil, isCmd, false
			}
			words = append(words, t.val)
		case 'x':
			isCmd = true
		case 'n':
			words = append(words, t.val)
		case 'w':
			p := otherAt(ts, k-1)
			switch {
			case otherConsts[t.val]:
			case otherLists[t.val] && otherIsP(ts, k+1, "("):
			case key(k):
			case p.kind == 'p' && p.val == ":" && (k == 1 || slices.Contains([]string{"(", ",", "[", "{"}, otherAt(ts, k-2).val)):
				// a symbol (:system)
			default:
				return nil, isCmd, false
			}
		case 'p':
			if !slices.Contains([]string{"(", ")", "[", "]", "{", "}", ",", ":", "::", "=", "=>"}, t.val) {
				return nil, isCmd, false
			}
		default:
			return nil, isCmd, false
		}
	}
	return words, isCmd, true
}

// receiver reads the receiver, whose last token is toks[v], of a method
// that starts the process it describes: a string ("ls".execute()), a list
// (["ls", "-l"].execute()), a parenthesized expression, or a call already
// read (Process("ls").!).
func (r *otherReader) receiver(toks []codeTok, v int) {
	rv := otherAt(toks, v)
	switch {
	case rv.kind == 's':
		r.add(rv.val, rv.lit)
	case rv.kind == 'x':
		// read on its own
	case rv.kind == 'p' && (rv.val == ")" || rv.val == "]"):
		open := map[string]string{")": "(", "]": "["}[rv.val]
		depth, b := 0, -1
		for j := v; j >= 0 && b < 0; j-- {
			if toks[j].kind != 'p' {
				continue
			}
			switch toks[j].val {
			case rv.val:
				depth++
			case open:
				depth--
			}
			if depth == 0 {
				b = j
			}
		}
		if b < 0 {
			r.unread()
			return
		}
		if prev := otherAt(toks, b-1); prev.kind == 'w' || prev.kind == 'v' || prev.kind == 's' || otherIsP(toks, b-1, ")") || otherIsP(toks, b-1, "]") {
			var end int
			switch {
			case rv.val == ")" && prev.kind == 'w' && otherNameIn(r.l.run, toks, b-1, &end):
				return // read as a call
			case rv.val == ")" && prev.kind == 'w' && otherLists[prev.val]:
			default:
				r.unread() // the value of another call, or an item of a list
				return
			}
		}
		inner := append(append([]codeTok{{kind: 'p', val: "("}}, toks[b+1:v]...), codeTok{kind: 'p', val: ")"})
		args, _, ok := codeArgs(inner, 0, r.l.concat)
		if !ok {
			r.unread()
			return
		}
		r.run(args)
	default:
		r.unread()
	}
}
