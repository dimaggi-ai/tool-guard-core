package engine

import (
	"maps"
	"path/filepath"
	"strings"
)

// The guard follows what a command reads on standard input through the
// structure of the command line, as the env egress check does (egressFlow):
// it walks the lists, pipelines and compound commands parseFlow reads. Text
// on a pipe reaches every command a compound command runs (curl … | (sh),
// curl … | if …; then sh; fi), the output of a compound command is the
// output of the pipelines in it (if …; then curl …; fi | sh), a function
// call runs its body on the standard input of the call (f() { curl …; }; f
// | sh), and a process substitution, a here-string or a here-document of a
// compound feeds its body. A text a command runs (sh -c, eval) reads the
// command's standard input.
//
// Fetched text stays fetched when it becomes words. The channels that turn
// text into words are followed with one model, a variable that holds
// fetched text (guardFlow.vars), and one test, guardPipeIn.wordFetched: a
// word is fetched when it expands such a variable or holds a command
// substitution whose output is fetched. The channels are:
//
//   - read, mapfile and readarray fill variables from standard input;
//   - an assignment, a declaration (export, local, declare, typeset,
//     readonly), set, printf -v and the list of a for or select loop fill
//     variables from their words (guardFlow.assign);
//   - a command substitution reads the standard input of its command, so
//     its output is fetched when that input is (curl … | sh -c "$(cat)");
//   - a function call gives its words to the body as positional parameters;
//   - xargs and GNU parallel turn the lines they read on standard input
//     into words of the command they run (guardFlow.items).
//
// The checks of one command (guardWords) are the same as for a flat
// pipeline; only what reaches the command's standard input is followed
// here.

// guardStream describes the text a command reads on standard input, or
// writes to standard output.
type guardStream struct {
	// piped: the command reads text from a pipe or a redirection.
	piped bool
	// fetched: a download or a decoder made the text.
	fetched bool
	// literal is the text when the guard can read it: what an echo or a
	// printf writes, a here-string, a here-document the shell does not
	// expand, passed on by cat or tee (guardProducerText).
	literal    string
	hasLiteral bool
}

// guardFlowMaxCalls is the number of function calls whose body one
// guardText reads again with the standard input of the call.
const guardFlowMaxCalls = 256

// guardFlow is what the guard learns across one command text.
type guardFlow struct {
	cwd    string
	depth  int
	res    *guardResult
	branch string
	netFds bool
	// funcs are the functions the text defines, and out what each body
	// writes when it reads nothing on standard input.
	funcs   map[string]*flowCmd
	out     map[string]guardStream
	calling map[string]bool
	calls   int
	// text is the command text (guardPipeIn.text).
	text string
	// vars are the variables that hold fetched text. "@" stands for the
	// positional parameters, and guardStdinItems for the words xargs or
	// parallel read. A variable stays marked once marked: the guard does
	// not know which branch of the text runs.
	vars map[string]bool
	// names are the files and program names the text wrote or set
	// (shell_guard_names.go).
	names *guardNames
	// known are the variables whose value the guard reads, and lastAssign
	// the last assignment word of each variable (shell_guard_vars.go).
	// assignCounts are the commands that may assign each name; assignAll:
	// a command may assign any name. ifsSet: the text assigns IFS.
	known        map[string]string
	lastAssign   map[string]shellToken
	assignCounts map[string]int
	assignAll    bool
	ifsSet       bool
}

// guardText checks a command text whose standard input is stdin. vars are
// the variables the caller knows hold fetched text, or nil. The text marks
// more of them in the same map: eval runs in the same shell, and a shell a
// command starts inherits the exported ones.
func guardText(cmd, cwd string, depth int, stdin guardStream, vars map[string]bool) guardResult {
	return guardTextIn(cmd, cwd, depth, stdin, vars, nil)
}

// guardTextIn is guardText with the names an outer text wrote, or nil: a
// text a command of it runs (sh -c, eval, a script it wrote) sees the files
// the text wrote before.
func guardTextIn(cmd, cwd string, depth int, stdin guardStream, vars map[string]bool, names *guardNames) guardResult {
	var res guardResult
	if depth > guardMaxDepth {
		res.raise(guardAsk, "the command nests more shells than the guard reads")
		return res
	}
	// Here-document bodies are split off so that each belongs to the
	// command that reads it. A body is still read as commands of its own,
	// as the tokenizer read it in line before: a shell that reads it runs
	// it.
	outer, docs, ok := splitHereDocs(cmd)
	if !ok {
		outer = cmd
		docs = nil
	}
	for _, d := range docs {
		r := guardCommand(d.text(), cwd, depth)
		res.raise(r.verdict, r.reason)
	}
	toks := tokenizeShell(outer)
	// Text bash cannot parse is read as far as it goes; when it carries a
	// download or decoded text, the guard does not guess what runs.
	if shellIncomplete(outer, toks) && (stdin.piped && stdin.fetched || guardTextFetches(cmd, depth)) {
		res.raise(guardAsk, "the command has syntax the guard cannot read (an unclosed quote or substitution, or an operator with no command), and it carries downloaded or decoded text")
	}
	if guardZshPatternValue(toks, outer) {
		res.raise(guardAsk, "zsh reads the value of an expansion the guard cannot read as a file pattern, and a glob qualifier in it can run code")
	}
	for _, t := range redirectTargets(toks) {
		if !t.unresolved && guardDiskDevice(t.value) {
			res.raise(guardDeny, "the command redirects output to the disk or memory device "+t.value)
		}
	}
	if vars == nil {
		vars = map[string]bool{}
	}
	if names == nil {
		names = newGuardNames()
	}
	fl := parseFlow(cmd)
	g := &guardFlow{
		cwd: cwd, depth: depth, res: &res, netFds: guardNetFds(toks), text: cmd,
		funcs: map[string]*flowCmd{}, out: map[string]guardStream{},
		calling: map[string]bool{}, vars: vars, names: names,
		known: map[string]string{}, lastAssign: map[string]shellToken{}, ifsSet: ifsAssignRe.MatchString(cmd),
	}
	g.assignCounts, g.assignAll = guardAssignCounts(cmd, fl)
	if depth == 0 {
		g.branch = guardPushBranch(toks, cwd)
	}
	g.list(fl, stdin)
	guardPromptSinks(cmd, toks, cwd, depth, vars, &res)
	for _, sub := range extractCommandSubsts(cmd) {
		if strings.TrimSpace(sub) == "" {
			continue
		}
		r := guardCommand(sub, cwd, depth+1)
		res.raise(r.verdict, r.reason)
	}
	return res
}

// list checks the pipelines of a list, each reading stdin, and returns what
// the list writes: the output of all of them.
func (g *guardFlow) list(l *flowList, stdin guardStream) guardStream {
	var out guardStream
	if l == nil || len(l.pipes) == 0 {
		return out
	}
	out.hasLiteral = true
	var lits strings.Builder
	for _, p := range l.pipes {
		o := g.pipe(p, stdin)
		out.fetched = out.fetched || o.fetched
		out.hasLiteral = out.hasLiteral && o.hasLiteral
		lits.WriteString(o.literal)
	}
	if out.hasLiteral {
		// Each literal is the exact bytes the pipeline writes
		// (guardProducerText), so the output of the list is their
		// concatenation.
		out.literal = lits.String()
	}
	return out
}

// pipe checks a pipeline whose first command reads stdin. Text a download
// or a decoder made stays fetched through every later command of the
// pipeline (curl … | tr a b | sh).
func (g *guardFlow) pipe(p *flowPipe, stdin guardStream) guardStream {
	in := stdin
	var out guardStream
	for i, c := range p.cmds {
		if i > 0 {
			in = out
			in.piped = true
		}
		out = g.cmd(c, in)
		out.fetched = out.fetched || in.fetched
	}
	return out
}

// pipeIn is the guardPipeIn of a command that reads s.
func (g *guardFlow) pipeIn(s guardStream) guardPipeIn {
	return guardPipeIn{
		piped: s.piped, fetched: s.fetched,
		literal: s.literal, hasLiteral: s.hasLiteral && s.piped,
		netFds: g.netFds, branch: g.branch, vars: g.vars, funcs: g.funcs,
		text: g.text, top: g.depth == 0, names: g.names,
	}
}

func (in guardPipeIn) stream() guardStream {
	return guardStream{piped: in.piped, fetched: in.fetched, literal: in.literal, hasLiteral: in.hasLiteral}
}

// cmd checks one command that reads stdin and returns what it writes.
func (g *guardFlow) cmd(c *flowCmd, stdin guardStream) guardStream {
	if c == nil {
		return guardStream{}
	}
	if c.fn != "" {
		// A definition runs nothing. Its body is checked here, reading
		// nothing, and again at a call that gives it standard input.
		g.funcs[c.fn] = c.def
		g.calling[c.fn] = true
		g.out[c.fn] = g.cmd(c.def, guardStream{})
		delete(g.calling, c.fn)
		return guardStream{}
	}
	// The words are read with the values of the variables the guard
	// knows by now; a subshell keeps its assignments to itself.
	c = g.resolveCmd(c)
	if c.kind == "(" {
		// A subshell assigns and unsets for itself. What it exports stays
		// carried: the guard does not drop a value it may have missed.
		known, last := maps.Clone(g.known), maps.Clone(g.lastAssign)
		restore := g.names.keepUnsets()
		defer func() {
			g.known, g.lastAssign = known, last
			restore()
		}()
	}

	// A command substitution in the words of the command reads the
	// command's standard input: curl … | echo "$(sh)" runs the download.
	// It is read here only when that input is fetched or a literal; it is
	// checked with no input in guardText.
	if stdin.piped && (stdin.fetched || stdin.hasLiteral) {
		for _, ws := range [][]shellToken{c.head, c.toks} {
			for _, t := range ws {
				if t.kind != tokWord {
					continue
				}
				for _, sub := range extractCommandSubsts(t.raw) {
					g.list(parseFlow(sub), stdin)
				}
			}
		}
	}

	// <(LIST): the output of LIST is a file the command reads; < <(LIST)
	// is its standard input.
	in := stdin
	runsText, shell, script := false, false, false
	if c.body == nil {
		runsText = guardRunsText(c.toks)
		if w := stripCommandPrefix(commandWords(c.toks)); len(w) > 0 {
			prog := filepath.Base(w[0].value)
			shell = guardShells[prog] || prog == "source" || prog == "."
			script = shell && guardProcScript(prog, w[1:])
		}
	}
	carried := false
	for _, pr := range c.procs {
		if pr.out {
			continue
		}
		o := g.list(pr.list, guardStream{})
		if o.fetched && runsText {
			g.res.raise(guardDeny, "the command runs text that a download or a decoder produces")
		}
		switch {
		case shell && !pr.redir && o.hasLiteral:
			// sh <(echo TEXT) runs TEXT as its script, as echo TEXT | sh
			// does.
			r := guardTextIn(o.literal, g.cwd, g.depth+1, guardStream{}, nil, g.names)
			g.res.raise(r.verdict, r.reason)
		case script && !pr.redir && !o.fetched:
			// source <(CMD) runs what CMD writes, which the guard cannot
			// read, as cat f | sh does.
			g.res.raise(guardAsk, "the command runs the output of a process substitution the guard cannot read")
		}
		if !pr.redir {
			script = false // the words after the script are its arguments
		}
		if pr.redir && (pr.fd == "" || pr.fd == "0") {
			in.piped, in.fetched = true, in.fetched || o.fetched
			in.literal, in.hasLiteral = o.literal, o.hasLiteral
		} else if o.fetched {
			carried = true
		}
	}
	pin := g.pipeIn(in)
	pin.carried = carried
	guardRedirIn(c.toks, c.docs, &pin)
	g.names.redirIn(c.toks, g.cwd, &pin)
	in = pin.stream()

	var out guardStream
	if c.body != nil {
		// Words after the closing word other than redirections are a
		// syntax error in bash and zsh; they are still checked as a
		// command, as a flat reading of the text would.
		if words := expandBraceWords(stripShellGrammar(commandWords(c.toks))); len(words) > 0 {
			guardWords(words, g.cwd, g.depth, pin, g.res)
		}
		if c.kind == "for" || c.kind == "select" {
			g.loopVar(c.head, pin)
		}
		out = g.list(c.body, in)
		out.fetched = out.fetched || in.fetched || carried || pin.carriesFetch(c.toks, c.docs)
	} else {
		out = g.simple(c, pin, carried)
	}

	// The files the redirections of the command write hold its output.
	g.names.recordRedirs(c.toks, g.cwd, out)

	// >(LIST) reads what the command writes there: its output, or, for a
	// file name such as tee's, what it reads.
	for _, pr := range c.procs {
		if !pr.out {
			continue
		}
		data := out
		data.piped = true
		if !pr.redir {
			data.fetched = data.fetched || in.fetched
		}
		g.list(pr.list, data)
	}
	return out
}

// simple checks a simple command whose standard input is in, and returns
// what it writes. carried: a <(LIST) of it holds fetched text.
func (g *guardFlow) simple(c *flowCmd, in guardPipeIn, carried bool) guardStream {
	// The guard reads the words bash runs: a brace list is expanded
	// first, so rm -rf {/,x} is rm -rf / x and {rm,-rf,/} is the program
	// rm. A list the reader cannot expand stays one unresolved word, and a
	// path position fails closed on it.
	// The variables the command assigns are marked before its words are
	// checked: an assignment before a command (x=$(curl …) sh -c 'eval
	// "$x"') is in the environment of the command it runs.
	cw := commandWords(c.toks)
	g.assign(cw, in)
	if guardSetsPath(cw) {
		g.names.path = true
	}
	// A prompt variable the command assigns runs its substitutions when a
	// shell prints the prompt (shell_prompt.go).
	guardRuns(promptRuns(cw), g.cwd, g.depth, in, g.res)
	words := expandBraceWords(stripShellGrammar(cw))
	in.assigns = cw[:len(cw)-len(stripShellGrammar(cw))]
	if len(words) == 0 {
		// GIT_SSH_COMMAND=… alone sets the value for the commands after.
		guardGitFindings(readGitEnv(in.assigns, false), "", g.cwd, g.depth, in, g.res)
		guardLoads(in.assigns, nil, g.cwd, g.depth, in, g.res)
		g.noteAssigns(cw, words)
		return guardStream{fetched: in.fetched}
	}
	guardWords(words, g.cwd, g.depth, in, g.res)
	g.noteAssigns(cw, words)
	g.forgetVars(words)
	g.names.record(words, g.cwd, in)
	// xargs or parallel puts the lines it reads into the words of the
	// command it runs: curl … | xargs -I{} sh -c '{}'.
	g.items(words, in)
	var out guardStream
	out.literal, out.hasLiteral = guardProducerText(words, in)
	// The output is downloaded or decoded text when the command runs a
	// downloader or a decoder, or when it holds fetched text in a word, a
	// here-string, a here-document or a <(LIST) it passes on: echo
	// "$(base64 -d f)" | sh, cat <<<"$(curl -s URL)" | bash, echo "$x" |
	// sh after x=$(curl -s URL). Fetched text on its standard input (cat
	// <&3 after exec 3<>/dev/tcp/HOST/PORT) is passed on as well, and so is
	// a fetched file a program that writes what it reads names (cat a.sh,
	// dd if=a.sh).
	out.fetched = guardFetchesOrDecodes(words) || in.carriesFetch(c.toks, c.docs) || in.fetched || carried ||
		g.names.readsFetched(words, g.cwd)

	rest, _ := guardUnwrap(words)
	if len(rest) == 0 || rest[0].unresolved {
		return out
	}
	name := rest[0].value
	if def, ok := g.funcs[name]; ok && rest[0].raw == name {
		// A function call runs the body on the standard input of the call,
		// with the functions defined by then (f() { g; }; g() { …; }; f).
		// Its words are the positional parameters of the body.
		for _, a := range rest[1:] {
			if in.wordFetched(a) {
				g.vars["@"] = true
			}
		}
		fo := g.out[name]
		if !g.calling[name] {
			if g.calls++; g.calls > guardFlowMaxCalls {
				g.res.raise(guardAsk, "the command calls more functions than the guard reads")
			} else {
				g.calling[name] = true
				fo = g.cmd(def, in.stream())
				delete(g.calling, name)
			}
		}
		out.fetched = out.fetched || fo.fetched
		if !out.hasLiteral {
			out.literal, out.hasLiteral = fo.literal, fo.hasLiteral
		}
		return out
	}
	switch filepath.Base(name) {
	case "read", "mapfile", "readarray":
		if in.piped && in.fetched {
			g.taint(filepath.Base(name), rest[1:])
		}
	}
	return out
}

// taint marks the variables a read, mapfile or readarray fills from fetched
// text: every argument that is a variable name (an option value that looks
// like one is marked too), or REPLY and MAPFILE when none is named.
func (g *guardFlow) taint(prog string, args []shellToken) {
	named := false
	for _, a := range args {
		if !a.unresolved && guardIsName(a.value) {
			g.vars[a.value] = true
			named = true
		}
	}
	if !named {
		if prog == "read" {
			g.vars["REPLY"] = true
		} else {
			g.vars["MAPFILE"] = true
		}
	}
}

// assign marks the variables a command fills from its words when one of
// the words is fetched (wordFetched): the assignments before the command
// and in the words of a wrapper (x=$(curl …), env x="$(curl …)" sh -c …),
// the assignments of a declaration (export, local, declare, typeset,
// readonly, integer, float), set (the positional parameters, and the
// variable of fish's set NAME VALUES), and printf -v NAME. A word of an
// assignment that expands a marked variable (y=$x) is fetched too.
func (g *guardFlow) assign(words []shellToken, in guardPipeIn) {
	i := 0
	for i < len(words) {
		name, ok := guardAssignName(words[i])
		if !ok {
			break
		}
		if in.wordFetched(words[i]) {
			g.vars[name] = true
		}
		i++
	}
	rest, _ := guardUnwrap(words[i:])
	for _, w := range words[i : len(words)-len(rest)] {
		if name, ok := guardAssignName(w); ok && in.wordFetched(w) {
			g.vars[name] = true
		}
	}
	if len(rest) == 0 || rest[0].unresolved {
		return
	}
	args := rest[1:]
	prog := filepath.Base(rest[0].value)
	switch {
	case flowDeclarations[prog]:
		for _, a := range args {
			if name, ok := guardAssignName(a); ok && in.wordFetched(a) {
				g.vars[name] = true
			}
		}
	case prog == "set":
		fetched := false
		for _, a := range args {
			fetched = fetched || in.wordFetched(a)
		}
		if !fetched {
			return
		}
		g.vars["@"] = true
		for _, a := range args {
			if !a.unresolved && guardIsName(a.value) {
				g.vars[a.value] = true
			}
		}
	case prog == "printf":
		name := ""
		fetched := false
		for k, a := range args {
			switch {
			case a.value == "-v" && k+1 < len(args):
				name = args[k+1].value
			case strings.HasPrefix(a.value, "-v") && len(a.value) > 2:
				name = a.value[2:]
			}
			fetched = fetched || in.wordFetched(a)
		}
		if fetched && guardIsName(name) {
			g.vars[name] = true
		}
	}
}

// loopVar marks the variable of a for or select loop whose list holds a
// fetched word: for l in $(curl …). A loop with no list runs over the
// positional parameters.
func (g *guardFlow) loopVar(head []shellToken, in guardPipeIn) {
	if len(head) == 0 || head[0].unresolved || !guardIsName(head[0].value) {
		return
	}
	fetched := len(head) == 1 && g.vars["@"]
	for _, w := range head[1:] {
		fetched = fetched || in.wordFetched(w)
	}
	if fetched {
		g.vars[head[0].value] = true
	}
}

// guardAssignName returns NAME for an assignment word NAME=VALUE,
// NAME+=VALUE or NAME[INDEX]=VALUE whose name is written unquoted.
func guardAssignName(w shellToken) (string, bool) {
	if w.kind != tokWord {
		return "", false
	}
	eq := strings.IndexByte(w.raw, '=')
	if eq <= 0 {
		return "", false
	}
	name := strings.TrimSuffix(w.raw[:eq], "+")
	if k := strings.IndexByte(name, '['); k > 0 && strings.HasSuffix(name, "]") {
		name = name[:k]
	}
	if !guardIsName(name) {
		return "", false
	}
	return name, true
}

// wordFetched reports whether the value of a word holds fetched text: it
// expands a variable that holds fetched text, or it holds a command
// substitution whose output is fetched. That is a substitution that
// downloads or decodes, and any substitution of a command whose standard
// input is fetched, since the substitution reads that input (curl … | sh
// -c "$(cat)"). This is the one test of the checks that ask whether a word
// a shell, eval, source or an interpreter runs is fetched text.
func (in guardPipeIn) wordFetched(w shellToken) bool {
	if guardUsesVar(w.raw, in.vars) {
		return true
	}
	subs := extractCommandSubsts(w.raw)
	if len(subs) > 0 && in.piped && in.fetched {
		return true
	}
	return guardSubstsFetch(subs)
}

// anyFetched reports whether one of the words is fetched (wordFetched).
func (in guardPipeIn) anyFetched(words []shellToken) bool {
	for _, w := range words {
		if in.wordFetched(w) {
			return true
		}
	}
	return false
}

// carriesFetch reports whether a command holds fetched text: in a word
// (an argument, an assignment, the word of a here-string or of another
// redirection), or in the body of an expanding here-document it reads, as
// the output of a download or a decoder or as a variable that holds
// fetched text.
func (in guardPipeIn) carriesFetch(toks []shellToken, docs []hereDoc) bool {
	for _, t := range toks {
		if t.kind == tokWord && in.wordFetched(t) {
			return true
		}
	}
	for _, d := range docs {
		if d.fetched(in.vars) {
			return true
		}
	}
	return false
}

// fetched reports whether an expanding here-document body holds the
// output of a download or a decoder, or expands a variable of vars. Quotes
// in a body are text, so a variable in them expands too.
func (d hereDoc) fetched(vars map[string]bool) bool {
	if !d.expands {
		return false
	}
	if guardSubstsFetch(d.substs()) {
		return true
	}
	return guardUsesVarQuoted(hereDocJoin(d.body, d.stripTabs), vars, false)
}

func guardIsName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || i > 0 && r >= '0' && r <= '9' {
			continue
		}
		return false
	}
	return true
}

// guardUsesVar reports whether a word expands one of vars: $NAME or
// ${NAME…} outside single quotes. A positional parameter ($1, ${10}, $@,
// $*) is the name "@".
func guardUsesVar(raw string, vars map[string]bool) bool {
	return guardUsesVarQuoted(raw, vars, true)
}

// guardUsesVarQuoted is guardUsesVar; with quotes false a quote is text
// (the body of a here-document) and every $NAME expands.
func guardUsesVarQuoted(raw string, vars map[string]bool, quotes bool) bool {
	if len(vars) == 0 {
		return false
	}
	double := false
	for i := 0; i < len(raw); i++ {
		if quotes && !double {
			if next, ok := skipShellQuote(raw, i); ok {
				i = next - 1
				continue
			}
		}
		switch ch := raw[i]; {
		case ch == '\\':
			i++
		case ch == '"' && quotes:
			double = !double
		case ch == '$':
			j := i + 1
			if j < len(raw) && raw[j] == '{' {
				j++
				for j < len(raw) && (raw[j] == '!' || raw[j] == '#') {
					j++
				}
			}
			if j < len(raw) && (raw[j] == '@' || raw[j] == '*' || raw[j] >= '1' && raw[j] <= '9') && vars["@"] {
				return true
			}
			k := j
			for k < len(raw) && (raw[k] == '_' || raw[k] >= 'a' && raw[k] <= 'z' || raw[k] >= 'A' && raw[k] <= 'Z' || k > j && raw[k] >= '0' && raw[k] <= '9') {
				k++
			}
			if k > j && vars[raw[j:k]] {
				return true
			}
		}
	}
	return false
}

// guardProcScript reports whether a shell, source or . call names no
// script among its words, so that its first <(LIST) word is the script it
// runs: sh <(CMD), bash -x <(CMD), source <(CMD). A -c TEXT runs the text
// instead.
func guardProcScript(prog string, args []shellToken) bool {
	if prog == "source" || prog == "." {
		return len(args) == 0
	}
	for _, a := range args {
		v := a.value
		if a.unresolved || len(v) < 2 || v[0] != '-' && v[0] != '+' || v[0] == '-' && v[1] != '-' && strings.ContainsRune(v, 'c') {
			return false
		}
	}
	return true
}
