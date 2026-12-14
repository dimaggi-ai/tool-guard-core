package engine

import (
	"path/filepath"
	"strings"
)

// This file holds the two readers of a command line that the checks which
// follow data through it share:
//
//   - parseFlow reads a command text into lists, pipelines and commands, with
//     the structure the flat token stream does not show: a subshell ( ), a
//     group { }, if, while, until, for, select and case bodies, function
//     definitions, process substitutions <( ) and >( ), and the here-document
//     bodies of each command.
//   - commandRuns returns the command texts one command runs: the text of
//     sh -c, eval, trap, su -c, script -c, runuser -c and watch, and the
//     commands a shell reads from its standard input.
//
// The env egress check (envEgress) and the publish reader
// (ReadPublishCommand) both call commandRuns, and both read what a command
// receives on standard input with publishStdin, so the texts the two follow
// cannot differ.

// flowCmd is one command of a pipeline.
type flowCmd struct {
	// toks are the words and redirections of a simple command, or the
	// redirections after a compound command. A process substitution is not
	// in them: it is in procs.
	toks []shellToken
	// docs are the bodies of the here-documents of the << and <<-
	// operators in toks, in their order.
	docs []hereDoc
	// kind is "" for a simple command, or the word that opens a compound
	// command: "(", "{", "if", "while", "until", "for", "select", "case".
	kind string
	// head are the words of the header of for, select and case: NAME in
	// WORDS, or the WORD that case matches.
	head []shellToken
	// body is the list a compound command runs. The condition of if, while
	// and until is part of it, and so is every branch.
	body *flowList
	// fn is the name a function definition defines, and def the command
	// that is its body. A definition runs nothing.
	fn  string
	def *flowCmd
	// procs are the process substitutions in the command.
	procs []flowProc
	// coproc: the command runs as a coprocess (coproc CMD, coproc NAME {
	// …; }). A later command reads its output from a descriptor: bash
	// <&${COPROC[0]}, zsh <&p.
	coproc bool
}

// flowProc is a process substitution.
type flowProc struct {
	list *flowList
	// out: >(LIST), whose standard input is what the command writes to
	// it; otherwise <(LIST), whose output the command reads.
	out bool
	// redir: the substitution is the operand of a redirection (< <(LIST),
	// > >(LIST)) on file descriptor fd ("" for the default one); otherwise
	// it is a word of the command, a file name the command is given.
	redir bool
	fd    string
}

// flowPipe is a pipeline: each command reads the output of the one before.
type flowPipe struct{ cmds []*flowCmd }

// flowList is a list of pipelines joined by ; & && || or newlines.
type flowList struct{ pipes []*flowPipe }

// flowMaxNest is the depth of nested compound commands and process
// substitutions parseFlow reads; deeper text is read as flat commands.
const flowMaxNest = 64

type flowParser struct {
	toks    []shellToken
	i       int
	docs    []hereDoc
	nextDoc int
	nest    int
	// braces is the number of { } groups open. zsh ends one at an
	// unquoted "}" word anywhere in a command ({ sh } runs sh), where bash
	// reads the word as an argument and wants a ";" first.
	braces int
}

// parseFlow reads a command text. A closing word or parenthesis with no
// opening one is skipped, and the text after it is read on.
func parseFlow(text string) *flowList {
	outer, docs, ok := splitHereDocs(text)
	if !ok {
		outer, docs = text, nil
	}
	p := &flowParser{toks: tokenizeShell(outer), docs: docs}
	l := &flowList{}
	for p.i < len(p.toks) {
		more := p.list(nil, false)
		l.pipes = append(l.pipes, more.pipes...)
		if p.i < len(p.toks) {
			p.i++ // a stray ")", ";;" or closing word
		}
	}
	return l
}

func (p *flowParser) peek(k int) (shellToken, bool) {
	if p.i+k < len(p.toks) {
		return p.toks[p.i+k], true
	}
	return shellToken{}, false
}

func flowSep(t shellToken, ok bool, v string) bool {
	return ok && t.kind == tokSep && t.value == v
}

// flowKeyword reports whether t is the unquoted reserved word v.
func flowKeyword(t shellToken, ok bool, v string) bool {
	return ok && t.kind == tokWord && !t.unresolved && t.raw == v && t.value == v
}

// list reads pipelines up to a ")", one of the closing words, the end of
// a case item (caseItem) or the end of the text. The closer is not read.
func (p *flowParser) list(closers map[string]bool, caseItem bool) *flowList {
	l := &flowList{}
	for p.i < len(p.toks) {
		t := p.toks[p.i]
		if t.kind == tokSep {
			switch t.value {
			case ")":
				return l
			case ";;", ";&", ";;&":
				if caseItem {
					return l
				}
				p.i++
				continue
			case "(":
			default:
				p.i++
				continue
			}
		}
		if t.kind == tokWord && !t.unresolved && t.raw == t.value {
			if closers[t.value] {
				return l
			}
			switch t.value {
			case "then", "else", "elif", "do":
				p.i++
				continue
			}
		}
		start := p.i
		if pipe := p.pipeline(closers); len(pipe.cmds) > 0 {
			l.pipes = append(l.pipes, pipe)
		}
		if p.i == start {
			p.i++
		}
	}
	return l
}

func (p *flowParser) pipeline(closers map[string]bool) *flowPipe {
	pipe := &flowPipe{}
	for p.i < len(p.toks) {
		if c := p.command(closers); c != nil {
			pipe.cmds = append(pipe.cmds, c)
		}
		t, ok := p.peek(0)
		if !ok || t.kind != tokSep || (t.value != "|" && t.value != "|&") {
			break
		}
		p.i++
	}
	return pipe
}

// command reads one command: a function definition, a compound command
// with the redirections after it, or a simple command.
func (p *flowParser) command(closers map[string]bool) *flowCmd {
	for {
		t, ok := p.peek(0)
		if flowKeyword(t, ok, "!") {
			p.i++
			continue
		}
		if flowKeyword(t, ok, "time") {
			p.i++
			// bash time -p prints the times in the POSIX format.
			if n, ok := p.peek(0); flowKeyword(n, ok, "-p") {
				p.i++
			}
			continue
		}
		break
	}
	t, ok := p.peek(0)
	if !ok {
		return nil
	}
	if t.kind == tokSep && t.value != "(" {
		return nil
	}
	if p.nest < flowMaxNest {
		if c := p.compound(closers); c != nil {
			return c
		}
	}
	c := &flowCmd{}
	p.words(c)
	return c
}

// compound reads a compound command or a function definition at the
// current token, or returns nil when there is none.
func (p *flowParser) compound(closers map[string]bool) *flowCmd {
	t, _ := p.peek(0)
	open := func(kind string, closer string) *flowCmd {
		p.nest++
		defer func() { p.nest-- }()
		if closer == "}" {
			p.braces++
			defer func() { p.braces-- }()
		}
		c := &flowCmd{kind: kind}
		if closer == ")" {
			c.body = p.list(nil, false)
			if t, ok := p.peek(0); flowSep(t, ok, ")") {
				p.i++
			}
		} else {
			c.body = p.list(map[string]bool{closer: true}, false)
			if t, ok := p.peek(0); flowKeyword(t, ok, closer) {
				p.i++
			}
		}
		p.words(c)
		return c
	}
	if t.kind == tokSep && t.value == "(" {
		p.i++
		return open("(", ")")
	}
	if t.kind != tokWord || t.unresolved || t.raw != t.value {
		return nil
	}
	switch t.value {
	case "{":
		p.i++
		return open("{", "}")
	case "if":
		p.i++
		return open("if", "fi")
	case "while", "until":
		p.i++
		return open(t.value, "done")
	case "for", "select":
		p.i++
		var head []shellToken
		if t2, ok := p.peek(0); flowSep(t2, ok, "(") {
			// for (( INIT; TEST; STEP )): arithmetic, up to the closing "))".
			depth := 0
			for p.i < len(p.toks) {
				x := p.toks[p.i]
				p.i++
				if x.kind == tokSep && x.value == "(" {
					depth++
				} else if x.kind == tokSep && x.value == ")" {
					depth--
					if depth <= 0 {
						if t3, ok := p.peek(0); flowSep(t3, ok, ")") {
							p.i++
						}
						break
					}
				}
			}
		}
		for p.i < len(p.toks) {
			x := p.toks[p.i]
			if x.kind == tokSep || flowKeyword(x, true, "do") {
				break
			}
			head = append(head, x)
			p.i++
		}
		c := open(t.value, "done")
		c.head = head
		return c
	case "case":
		p.i++
		return p.caseCmd()
	case "function":
		name, ok := p.peek(1)
		if !ok || name.kind != tokWord {
			return nil
		}
		p.i += 2
		if a, ok := p.peek(0); flowSep(a, ok, "(") {
			if b, ok := p.peek(1); flowSep(b, ok, ")") {
				p.i += 2
			}
		}
		return p.funcDef(name.value, closers)
	case "coproc":
		p.i++
		if n, ok := p.peek(1); ok && n.kind == tokWord && (n.value == "{" && n.raw == "{") {
			p.i++ // coproc NAME { ...
		} else if ok && n.kind == tokSep && n.value == "(" {
			p.i++ // coproc NAME ( ...
		}
		c := p.command(closers)
		if c != nil {
			c.coproc = true
		}
		return c
	}
	// NAME ( ) COMMAND
	if a, ok := p.peek(1); flowSep(a, ok, "(") {
		if b, ok := p.peek(2); flowSep(b, ok, ")") {
			p.i += 3
			return p.funcDef(t.value, closers)
		}
	}
	return nil
}

// funcDef reads the body of a function definition: the next command.
func (p *flowParser) funcDef(name string, closers map[string]bool) *flowCmd {
	for {
		t, ok := p.peek(0)
		if !flowSep(t, ok, "\n") {
			break
		}
		p.i++
	}
	def := p.command(closers)
	if def == nil {
		def = &flowCmd{}
	}
	return &flowCmd{fn: name, def: def}
}

// caseCmd reads case WORD in [(]PATTERN) LIST ;; ... esac after "case".
func (p *flowParser) caseCmd() *flowCmd {
	p.nest++
	defer func() { p.nest-- }()
	c := &flowCmd{kind: "case", body: &flowList{}}
	for p.i < len(p.toks) {
		x := p.toks[p.i]
		if x.kind == tokSep || flowKeyword(x, true, "in") {
			break
		}
		c.head = append(c.head, x)
		p.i++
	}
	if t, ok := p.peek(0); flowKeyword(t, ok, "in") {
		p.i++
	}
	esac := map[string]bool{"esac": true}
	for p.i < len(p.toks) {
		t := p.toks[p.i]
		if t.kind == tokSep && (t.value == "\n" || t.value == ";" || t.value == ";;" || t.value == ";&" || t.value == ";;&") {
			p.i++
			continue
		}
		if flowKeyword(t, true, "esac") {
			p.i++
			break
		}
		if flowSep(t, true, "(") {
			p.i++
		}
		// The patterns, up to the ")" that ends them.
		for p.i < len(p.toks) && !flowSep(p.toks[p.i], true, ")") {
			p.i++
		}
		if p.i < len(p.toks) {
			p.i++
		}
		start := p.i
		item := p.list(esac, true)
		c.body.pipes = append(c.body.pipes, item.pipes...)
		if t, ok := p.peek(0); flowSep(t, ok, ")") && p.i == start {
			p.i++
		}
	}
	p.words(c)
	return c
}

// words reads the words and redirections of a command up to the next
// control operator. A redirection operator < or > followed by "(" is a
// process substitution; after another redirection operator (< <(LIST))
// it is that redirection's operand.
func (p *flowParser) words(c *flowCmd) {
	for p.i < len(p.toks) {
		t := p.toks[p.i]
		if t.kind == tokSep {
			if t.value == "(" && p.arrayValue(c) {
				continue
			}
			return
		}
		if p.braces > 0 && len(c.toks) > 0 && flowKeyword(t, true, "}") {
			return // zsh: the "}" ends the group
		}
		if (t.kind == tokRedirRead && t.value == "<" || t.kind == tokRedirWrite && t.value == ">") && p.nest < flowMaxNest {
			if n, ok := p.peek(1); flowSep(n, ok, "(") {
				pr := flowProc{out: t.value == ">"}
				if k := len(c.toks) - 1; k >= 0 && isRedirKind(c.toks[k].kind) {
					pr.redir, pr.fd = true, c.toks[k].fd
					if c.toks[k].value == "<<<" || strings.HasPrefix(c.toks[k].value, "<<") {
						pr.redir = false
					} else {
						c.toks = c.toks[:k]
					}
				}
				p.i += 2
				p.nest++
				pr.list = p.list(nil, false)
				p.nest--
				if e, ok := p.peek(0); flowSep(e, ok, ")") {
					p.i++
				}
				c.procs = append(c.procs, pr)
				continue
			}
		}
		if t.kind == tokRedirRead && (t.value == "<<" || t.value == "<<-") {
			if p.nextDoc < len(p.docs) {
				c.docs = append(c.docs, p.docs[p.nextDoc])
				p.nextDoc++
			} else {
				c.docs = append(c.docs, hereDoc{})
			}
		}
		c.toks = append(c.toks, t)
		p.i++
	}
}

// flowDeclarations are the builtins whose NAME=VALUE arguments are
// assignments, with an array value too.
var flowDeclarations = map[string]bool{
	"declare": true, "typeset": true, "local": true, "export": true,
	"readonly": true, "integer": true, "float": true,
}

// arrayValue reads the value of an array assignment NAME=( WORDS ) or
// NAME+=( WORDS ) at the "(" after the assignment word, the last token of
// c, into that word: its raw text and value hold the list, and it is
// unresolved when a word of the list is. The tokenizer ends the word at
// the "("; without this the list would be read as a subshell that runs
// its first word. It reports false, and reads nothing, when the last token
// is no such word or the list holds an operator other than a newline.
func (p *flowParser) arrayValue(c *flowCmd) bool {
	k := len(c.toks) - 1
	if k < 0 || c.toks[k].kind != tokWord || c.toks[k].unresolved || !strings.HasSuffix(c.toks[k].raw, "=") {
		return false
	}
	if _, ok := guardAssignName(c.toks[k]); !ok {
		return false
	}
	// Only an assignment before the command or after a declaration
	// builtin takes a list; elsewhere zsh reads NAME=(…) as a pattern.
	for n, t := range c.toks[:k] {
		if _, ok := guardAssignName(t); ok {
			continue
		}
		if n == 0 && t.kind == tokWord && t.raw == t.value && flowDeclarations[t.value] {
			continue
		}
		if n > 0 && flowDeclarations[c.toks[0].value] && t.kind == tokWord && strings.HasPrefix(t.value, "-") {
			continue
		}
		return false
	}
	w := c.toks[k]
	raws, vals, marks := []string{w.raw + "("}, []string{w.value + "("}, []string{w.marked + "("}
	j := p.i + 1
	for ; j < len(p.toks); j++ {
		t := p.toks[j]
		if t.kind == tokSep {
			if t.value == ")" {
				break
			}
			if t.value == "\n" {
				continue
			}
			return false
		}
		if t.kind != tokWord {
			return false
		}
		raws, vals, marks = append(raws, t.raw), append(vals, t.value), append(marks, t.marked)
		w.unresolved = w.unresolved || t.unresolved
	}
	if j >= len(p.toks) {
		return false
	}
	w.raw = strings.Join(raws, " ") + ")"
	w.value = strings.Join(vals, " ") + ")"
	w.marked = strings.Join(marks, " ") + ")"
	c.toks[k] = w
	p.i = j + 1
	return true
}

// eachTok calls fn for every token of l and of the commands nested in it,
// until fn returns true. It reports whether fn did.
func (l *flowList) eachTok(fn func(shellToken) bool) bool {
	if l == nil {
		return false
	}
	for _, pipe := range l.pipes {
		for _, c := range pipe.cmds {
			if c.eachTok(fn) {
				return true
			}
		}
	}
	return false
}

func (c *flowCmd) eachTok(fn func(shellToken) bool) bool {
	if c == nil {
		return false
	}
	for _, t := range c.head {
		if fn(t) {
			return true
		}
	}
	for _, t := range c.toks {
		if fn(t) {
			return true
		}
	}
	if c.body.eachTok(fn) || c.def.eachTok(fn) {
		return true
	}
	for _, pr := range c.procs {
		if pr.list.eachTok(fn) {
			return true
		}
	}
	return false
}

// shellRun is a command text that a command runs.
type shellRun struct {
	// text is the text, with each expansion whose value is not known left
	// out; unread is true when there was one.
	text   string
	unread bool
	// marked is the text with shellUnresolvedMark at each expansion left
	// out of text, for the readers that tokenize it again (the net of
	// protect_net.go). It is empty when the reader of the text kept no
	// marks; markedText then returns text, or reports an unread text.
	marked string
	// what names how the text runs, for a reason: "bash -c", "eval",
	// "trap", "su -c", "watch".
	what string
	// fresh: another shell runs the text, so the variables the command
	// line assigned are not set in it (eval and trap run in the same one).
	fresh bool
	// stdin: the shell reads its commands from standard input. text is
	// empty; the caller reads the input with publishStdin. maybe: the
	// option list could not be read, so the shell may or may not.
	stdin, maybe bool
	// fish: fish runs the text. A -c or -C text is already translated
	// (fishToPOSIX); text read from standard input is not.
	fish bool
	// src are the words the text comes from.
	src []shellToken
	// reads are the words of a command whose input files the program of
	// the text reads (split --filter=CMD FILE, tar -xf A.TAR
	// --to-command=CMD): a file among them that a download wrote is the
	// program's input.
	reads []shellToken
}

// markedText returns the text of the run with shellUnresolvedMark at each
// expansion that is not known. ok is false when the run is not a text
// (a shell reading standard input) or holds such an expansion and its
// reader kept no marks.
func (r shellRun) markedText() (string, bool) {
	switch {
	case r.stdin:
		return "", false
	case r.marked != "":
		return r.marked, true
	case !r.unread:
		return r.text, true
	}
	return "", false
}

// wordMarked returns the word with shellUnresolvedMark at each expansion
// that is not known: its marked form, or its value when it has none.
func wordMarked(w shellToken) string {
	if w.marked != "" {
		return w.marked
	}
	return w.value
}

// commandRuns returns the command texts a command runs. words are the
// command after its wrappers (stripCommandPrefix, pubPeel): a shell with
// -c or reading standard input, eval, trap, watch, compgen and complete -C
// and -W, bind -x, zsh print -P, print -s and r (shell_prompt.go), the
// command-valued settings gh config set writes, and a wrapper that
// takes no trailing command (su -c, script -c, su reading standard input:
// wrapperSpecs). What the wrappers before the command run (sudo -s, env
// -S) is read by wrapperRuns. Every other command runs none.
func commandRuns(words []shellToken) []shellRun {
	if len(words) == 0 || words[0].unresolved {
		return nil
	}
	// prog is the name of a program on disk (programName: bash.exe is
	// bash); name is the word as a shell builtin reads it, in which the
	// case counts (eval, trap, r).
	prog := programName(words[0].value)
	name := filepath.Base(words[0].value)
	join := func(ws []shellToken, what string, fresh bool) []shellRun {
		run := shellRun{what: what, fresh: fresh}
		parts := make([]string, 0, len(ws))
		marked := make([]string, 0, len(ws))
		for _, w := range ws {
			run.unread = run.unread || w.unresolved
			parts = append(parts, w.value)
			marked = append(marked, wordMarked(w))
		}
		run.text = strings.Join(parts, " ")
		run.marked = strings.Join(marked, " ")
		run.src = ws
		return []shellRun{run}
	}
	if runs, ok := noCmdWrapperRuns(words); ok {
		return runs
	}
	if args, ok := gitArgv(words); ok {
		// What git runs: settings, aliases, exec options (git_exec.go).
		return readGitCall(nil, args).shellRuns(true)
	}
	if fam := interpCodeFamily(prog); fam != "" {
		// The commands inline interpreter code starts (shell_interp_code.go).
		return interpCodeRuns(fam, words)
	}
	switch {
	case isShellInterpreter(prog):
		c := parseShellCall(words[0].value, words[1:])
		var out []shellRun
		for _, t := range c.commands {
			out = append(out, shellRun{text: t.value, marked: wordMarked(t), unread: t.unresolved, what: prog + " -c", fresh: true, fish: prog == "fish"})
		}
		switch {
		case !c.known:
			out = append(out, shellRun{stdin: true, maybe: true, what: prog, fresh: true, fish: prog == "fish"})
		case c.stdin && !c.dashC:
			out = append(out, shellRun{stdin: true, what: prog, fresh: true, fish: prog == "fish"})
		}
		return out
	case name == "eval":
		return join(words[1:], "eval", false)
	case name == "compgen" || name == "complete":
		return completionRuns(name, words[1:])
	case name == "bind":
		return bindRuns(words[1:])
	case name == "print":
		return printPromptRuns(words[1:])
	case name == "r":
		// zsh r is fc -e -: it runs a history entry again.
		return fcRuns(append([]shellToken{plainWord("-e"), plainWord("-")}, words[1:]...))
	case prog == "gh":
		return ghConfigRuns(words[1:])
	case name == "trap":
		args := words[1:]
		if len(args) > 0 && args[0].value == "--" {
			args = args[1:]
		}
		if len(args) == 0 || strings.HasPrefix(args[0].value, "-") {
			return nil
		}
		return join(args[:1], "trap", false)
	case name == "mapfile" || name == "readarray":
		return mapfileRuns(name, words[1:])
	case name == "fc":
		return fcRuns(words[1:])
	case name == "history":
		// history -s ARGS adds ARGS to the history as one entry, which fc
		// runs again.
		args := words[1:]
		if len(args) > 0 && args[0].value == "-s" {
			return join(args[1:], "history -s", false)
		}
	case prog == "watch":
		args := words[1:]
		i := 0
		for i < len(args) && strings.HasPrefix(args[i].value, "-") {
			switch args[i].value {
			case "-n", "--interval", "-q", "--equexit":
				i++
			}
			i++
			if i > 0 && args[i-1].value == "--" {
				break
			}
		}
		if i < len(args) {
			return join(args[i:], "watch", true)
		}
	}
	return nil
}

// ghCommandKeys are the gh settings whose value gh runs as a program with
// its arguments (gh help config): the editor, the pager and the browser.
var ghCommandKeys = map[string]bool{"editor": true, "pager": true, "browser": true}

// ghConfigRuns reads `gh config set [-h HOST] KEY VALUE`: gh writes the
// value, and a later gh call runs it when KEY is one of ghCommandKeys. A
// key the guard cannot read may be one of them.
func ghConfigRuns(args []shellToken) []shellRun {
	var pos []shellToken
	for i := 0; i < len(args); i++ {
		a := args[i]
		v := a.value
		switch {
		case a.unresolved && !strings.HasPrefix(v, "-"):
			pos = append(pos, a)
		case v == "--":
			pos = append(pos, args[i+1:]...)
			i = len(args)
		case v == "-h" || v == "--host" || v == "-R" || v == "--repo":
			i++
		case strings.HasPrefix(v, "-"):
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) < 4 || pos[0].unresolved || pos[0].value != "config" || pos[1].unresolved || pos[1].value != "set" {
		return nil
	}
	key, val := pos[2], pos[3]
	if !key.unresolved && !ghCommandKeys[key.value] {
		return nil
	}
	if !val.unresolved && strings.TrimSpace(val.value) == "" {
		return nil
	}
	return []shellRun{{text: val.value, unread: val.unresolved || key.unresolved, what: "the gh setting " + key.raw,
		fresh: true, src: []shellToken{val}}}
}
