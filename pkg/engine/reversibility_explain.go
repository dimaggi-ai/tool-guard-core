package engine

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// ExplainReversibility returns the class ClassifyReversibility gives a tool
// call and, for a class other than reversible, the part of the call that set
// it: the program, the redirection, the SQL statement, the HTTP method or
// the tool name. The text names what the classifier objects to, so a rule
// that gates on reversibility can say why it fired. It is empty for a
// reversible call.
//
// The mapping is the one documented on ClassifyReversibility: authoritative
// parameter surfaces (sql, command/cmd, argv, url) decide, and a tool name
// that carried a signal is merged by worst-wins.
func ExplainReversibility(env domain.ActionEnvelope) (ReversibilityClass, string) {
	nameClass := nameGroupReversibility(env.ToolName, env.ToolGroup)
	params := parseParams(env.Parameters)

	authSurface, why := Reversible, ""
	hasAuth := false
	consider := func(c ReversibilityClass, w string) {
		if reversibilityRank(c) > reversibilityRank(authSurface) {
			why = w
		}
		authSurface = worst(authSurface, c)
		hasAuth = true
	}
	// Only parameters.sql is consulted — the field sql_classify keys off — so a
	// natural-language "query" param on a search tool is never misread as SQL.
	if sql := firstString(params, "sql"); sql != "" {
		c := sqlReversibility(sql)
		consider(c, fmt.Sprintf("SQL %q is %s", shortRaw(sql), c))
	}
	// command/cmd is itself an execution surface. Parse it regardless of the
	// declared tool name so an MCP server cannot hide `rm -rf` behind `get_*`.
	if cmd := firstString(params, "command", "cmd"); cmd != "" {
		consider(shellReversibilityWhy(cmd, 0))
	}
	if argv, ok := normalizeArgv(params["argv"]); ok && len(argv) > 0 {
		c := argvReversibility(argv)
		consider(c, argvWhy(argv, argv, c))
	}
	// Outbound HTTP: a URL is an execution surface. A missing or blank method is
	// Unknown rather than evidence that the request is safe.
	if firstString(params, "url") != "" {
		method := firstString(params, "method")
		c := httpMethodReversibility(method)
		if strings.TrimSpace(method) == "" {
			consider(c, "the HTTP request names no method")
		} else {
			consider(c, fmt.Sprintf("HTTP method %q can change state at the endpoint", method))
		}
	}

	nameWhy := ""
	switch nameClass {
	case Unknown:
		nameWhy = fmt.Sprintf("the classifier does not recognise the tool %q (group %q) by its name", env.ToolName, env.ToolGroup)
	case Irreversible:
		nameWhy = fmt.Sprintf("the tool %q (group %q) is irreversible by its name", env.ToolName, env.ToolGroup)
	case Recoverable:
		nameWhy = fmt.Sprintf("the tool %q (group %q) changes state by its name", env.ToolName, env.ToolGroup)
	}
	if hasAuth {
		class := authSurface
		// Respect a name that carried a real signal; ignore a name that told us
		// nothing (Unknown) so it cannot mask the parsed action.
		if nameClass != Unknown {
			if reversibilityRank(nameClass) > reversibilityRank(class) {
				why = nameWhy
			}
			class = worst(class, nameClass)
		}
		if class == Reversible {
			why = ""
		}
		return class, why
	}
	return nameClass, nameWhy
}

// shellReversibilityWhy is shellReversibilityRec with the part of the
// command that set the class: the first redirection, command or here-document
// at the worst level found.
//
// A here-document body is not a list of commands of the shell that reads the
// command line (splitHereDocs). It is read as commands only when the command
// it feeds is a shell that reads its commands from standard input
// (bash - <<EOF). The command substitutions of a body whose delimiter is not
// quoted run in the outer shell, so they are classified too. A body that
// feeds any other program is that program's input: `cat <<EOF` is a read and
// `python3 - <<EOF` is as unknown as `python3 script.py`.
func shellReversibilityWhy(cmd string, depth int) (ReversibilityClass, string) {
	return shellReversibilityWhyDocs(cmd, depth, true)
}

// shellReversibilityWhyDocs is shellReversibilityWhy. With split false the
// here-document bodies are not taken out, and every line is read as a
// command.
func shellReversibilityWhyDocs(cmd string, depth int, split bool) (ReversibilityClass, string) {
	outer, docs := cmd, []hereDoc(nil)
	if split {
		if o, d, ok := splitHereDocs(cmd); ok {
			outer, docs = o, d
		}
	}
	toks := tokenizeShell(outer)
	class, why := Reversible, ""
	saw := false
	note := func(c ReversibilityClass, w string) {
		saw = true
		if reversibilityRank(c) > reversibilityRank(class) {
			class, why = c, w
		}
	}

	for _, t := range redirectTargets(toks) {
		note(redirectReversibility(t), redirectWhy(t))
	}
	next := 0
	for _, seg := range splitShellSegments(toks) {
		// The here-documents of this command, in the order of their
		// operators.
		var mine []hereDoc
		for _, t := range seg {
			if t.kind == tokRedirRead && (t.value == "<<" || t.value == "<<-") && next < len(docs) {
				mine = append(mine, docs[next])
				next++
			}
		}
		// A shell that runs a here-document as its commands, with no option
		// that runs anything else (bash - <<EOF, sh -s <<EOF, bash -eu), is
		// classified by the commands of the body instead of by its name.
		prog := stripCommandPrefix(commandWords(seg))
		runsBody := len(mine) > 0 && len(prog) > 0 && !prog[0].unresolved &&
			isShellInterpreter(filepath.Base(prog[0].value)) && shellReadsStdin(prog[0].value, prog[1:])
		for _, a := range prog[min(1, len(prog)):] {
			if !hereDocShellArg.MatchString(a.raw) {
				runsBody = false
			}
		}
		// A Python that reads its program from a here-document is judged by
		// that program (pythonCodeReadsOnly), like python3 -c.
		runsPython := len(mine) == 1 && len(prog) > 0 && !prog[0].unresolved &&
			isPythonProg(filepath.Base(prog[0].value)) && pythonHereDocRuns(wordValues(prog[1:]))
		all := commandWords(seg)
		if len(all) > 0 {
			saw = true
		}
		words, header := stripReservedWords(stripLeadingAssignments(all))
		words = stripLeadingAssignments(words)
		switch {
		case header || len(words) == 0 || runsBody:
		case programEnvAssignment(all) != "":
			note(Unknown, fmt.Sprintf("the assignment %s= names a program or configuration the command runs with", programEnvAssignment(all)))
		case runsPython:
			if pythonCodeReadsOnly(mine[0].text()) {
				note(Reversible, "")
			} else {
				note(Unknown, fmt.Sprintf("the here-document run by %s: the classifier cannot show that the program only reads", filepath.Base(prog[0].value)))
			}
		default:
			if c, w, ok := shellDashCReversibility(words, depth); ok {
				note(c, w)
				break
			}
			argv := wordValues(words)
			c := argvReversibility(argv)
			note(c, argvWhy(argv, rawWords(words), c))
		}
		if len(mine) == 0 {
			continue
		}
		saw = true
		for _, d := range mine {
			if d.expands && depth < maxShellSubstDepth {
				for _, sub := range d.substs() {
					if strings.TrimSpace(sub) == "" {
						continue
					}
					c, w := shellReversibilityWhy(sub, depth+1)
					note(c, w)
				}
			}
			if !runsBody {
				continue
			}
			if depth >= maxShellSubstDepth {
				note(Unknown, "a here-document nested deeper than the classifier reads")
				continue
			}
			// The shell runs the text it receives (hereDoc.text). An
			// expansion of the outer shell in it is a value the command line
			// does not show, read again as commands: as with bash -c "$CMD",
			// the class is at least Unknown.
			if d.outer() {
				note(Unknown, fmt.Sprintf("the here-document run by %s holds an expansion of the outer shell: the text it runs is not known", filepath.Base(prog[0].value)))
			}
			text := d.text()
			if strings.TrimSpace(text) == "" {
				continue
			}
			c, w := shellReversibilityWhy(text, depth+1)
			note(c, fmt.Sprintf("the here-document run by %s: %s", filepath.Base(prog[0].value), w))
		}
	}
	if next < len(docs) {
		// A body no operator of the token stream claims: read the text
		// with every line as a command.
		return shellReversibilityWhyDocs(cmd, depth, false)
	}
	if depth < maxShellSubstDepth {
		for _, sub := range extractCommandSubsts(outer) {
			if strings.TrimSpace(sub) == "" {
				continue
			}
			c, w := shellReversibilityWhy(sub, depth+1)
			note(c, w)
		}
	}
	if !saw {
		return Unknown, "the command holds nothing the classifier can read"
	}
	if class == Reversible {
		why = ""
	}
	return class, why
}

// shellDashCReversibility classifies `bash -c TEXT` (any shell of
// shellInterpreters) by TEXT, when the shell is the program itself, its
// options only change how it runs (parseShellCall: plain, no file it
// writes, no input it reads) and every text is resolved. ok is false for any
// other command.
func shellDashCReversibility(words []shellToken, depth int) (ReversibilityClass, string, bool) {
	if len(words) < 2 || words[0].unresolved || words[0].raw != words[0].value ||
		!isShellInterpreter(filepath.Base(words[0].value)) {
		return "", "", false
	}
	c := parseShellCall(words[0].value, words[1:])
	if !c.known || !c.dashC || !c.plain || c.runsInput || len(c.files) > 0 || len(c.commands) == 0 {
		return "", "", false
	}
	if depth >= maxShellSubstDepth {
		return Unknown, "a shell command text nested deeper than the classifier reads", true
	}
	class, why := Reversible, ""
	for _, t := range c.commands {
		if t.unresolved {
			return "", "", false
		}
		cc, w := shellReversibilityWhy(t.value, depth+1)
		if reversibilityRank(cc) > reversibilityRank(class) {
			class, why = cc, fmt.Sprintf("the text run by %s -c: %s", filepath.Base(words[0].value), w)
		}
	}
	return class, why, true
}

// rawWords are the words as written in the command.
func rawWords(words []shellToken) []string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = w.raw
	}
	return out
}

// argvWhy names what in one command set its class. shown is the command as
// written.
func argvWhy(argv, shown []string, c ReversibilityClass) string {
	text := shortRaw(strings.Join(shown, " "))
	stripped, _ := unwrapShellWrappers(argv)
	switch c {
	case Unknown:
		if len(stripped) == 0 || stripped[0] == "" {
			return fmt.Sprintf("the classifier cannot see which program %q runs", text)
		}
		prog := filepath.Base(stripped[0])
		if classifierKnowsProgram(prog) {
			return fmt.Sprintf("%q: no rule of the classifier shows this use of %q to be reversible", text, prog)
		}
		return fmt.Sprintf("%q: the classifier does not recognise the program %q", text, prog)
	case Irreversible:
		return fmt.Sprintf("%q cannot be undone", text)
	case Recoverable:
		return fmt.Sprintf("%q changes files", text)
	}
	return ""
}

// classifierKnowsProgram reports whether the classifier has rules for prog,
// so an unknown class means only that this use of it matched none of them:
// git, a program whose read-only forms it knows (readOnlyProgram), and a
// program it classifies when run with no argument.
func classifierKnowsProgram(prog string) bool {
	if prog == "git" {
		return true
	}
	if _, ok := readOnlyProgram(prog, nil); ok {
		return true
	}
	return classifyArgv0([]string{prog}) != Unknown
}

// redirectWhy names a redirection that is not reversible.
func redirectWhy(t redirTarget) string {
	if t.unresolved {
		return fmt.Sprintf("the output redirection target %q is built from an expansion", shortRaw(t.raw))
	}
	switch redirectReversibility(t) {
	case Irreversible:
		return fmt.Sprintf("the output redirection writes the device or kernel file %q", shortRaw(t.value))
	case Recoverable:
		return fmt.Sprintf("the output redirection writes %q", shortRaw(t.value))
	}
	return ""
}

// envPrintsOnly reports whether argv is `env` with no program to run: it
// prints the environment. Only options that select what is printed count;
// any other option (-S, -C, a value the wrapper reader does not know) does
// not.
func envPrintsOnly(argv []string) bool {
	if len(argv) == 0 || filepath.Base(argv[0]) != "env" {
		return false
	}
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "-0" || a == "--null" || a == "-i" || a == "--ignore-environment" || a == "-":
		case a == "-u" || a == "--unset":
			i++
		case strings.HasPrefix(a, "--unset="), strings.HasPrefix(a, "-u") && len(a) > 2:
		case !strings.HasPrefix(a, "-") && envAssignRe.MatchString(a):
		default:
			return false
		}
	}
	return true
}

// envAssignRe matches an assignment argument of env.
var envAssignRe = lazyRegexp(`^[A-Za-z_][A-Za-z0-9_]*=`)

// hereDocShellArg matches an argument of a shell that runs a here-document
// and nothing else: "-", "-s", "--" and the options -e, -u, -x, -v, -s in
// any cluster.
var hereDocShellArg = lazyRegexp(`^(-|--|-[euxvs]+)$`)

// hereDoc is one here-document body as written. expands is true when its
// delimiter is not quoted, so the shell expands $(...) and backquotes in it;
// stripTabs is true for <<-. A check reads it with text and substs
// (heredoc_text.go), not as written.
type hereDoc struct {
	body      string
	expands   bool
	stripTabs bool
}

// hereDocDelimRe matches a delimiter word this reader accepts.
var hereDocDelimRe = lazyRegexp(`^[A-Za-z0-9_.-]+$`)

// splitHereDocs removes the here-document bodies from a command text. outer
// is the text without the bodies and their closing lines; the operators and
// delimiter words stay, so the tokenizer still sees `<< EOF` as an input
// redirection. docs are the bodies in the order of their operators.
//
// ok is false, and the caller reads the text as before, when the text could
// be read in more than one way: an arithmetic "((", an operator inside a
// command substitution, backquotes or a quote that spans lines, a line that
// ends in a backslash while a body is due, a delimiter that is not a plain
// word, or a body with no closing line.
func splitHereDocs(cmd string) (outer string, docs []hereDoc, ok bool) {
	if !strings.Contains(cmd, "<<") {
		return cmd, nil, true
	}
	if strings.Contains(cmd, "((") {
		return cmd, nil, false
	}
	type pending struct {
		delim     string
		stripTabs bool
		quoted    bool
	}
	lines := strings.SplitAfter(cmd, "\n")
	var out strings.Builder
	single, double := false, false
	for i := 0; i < len(lines); {
		line := lines[i]
		i++
		var due []pending
		subst, back := 0, false
		for j := 0; j < len(line); j++ {
			c := line[j]
			switch {
			case single:
				if c == '\'' {
					single = false
				}
				continue
			case double:
				switch c {
				case '\\':
					j++
				case '"':
					double = false
				case '`':
					return cmd, nil, false
				}
				continue
			}
			if !single && !double {
				if next, closed, ok := skipShellQuoteEnd(line, j); ok {
					if !closed {
						if line[j] == '$' {
							// Multi-line ANSI-C $'...' quote: treat conservatively as ambiguous.
							return cmd, nil, false
						}
						single = true
						break
					}
					j = next - 1
					continue
				}
			}
			switch {
			case c == '\\':
				j++
			case c == '"':
				double = true
			case c == '`':
				back = !back
			case c == '$' && j+1 < len(line) && line[j+1] == '(':
				subst++
				j++
			case c == ')' && subst > 0:
				subst--
			case c == '#' && (j == 0 || strings.IndexByte(" \t;&|()", line[j-1]) >= 0):
				j = len(line) // a comment runs to the end of the line
			case c == '<' && strings.HasPrefix(line[j:], "<<<"):
				j += 2
			case c == '<' && strings.HasPrefix(line[j:], "<<"):
				if subst > 0 || back {
					return cmd, nil, false
				}
				k := j + 2
				p := pending{}
				if k < len(line) && line[k] == '-' {
					p.stripTabs = true
					k++
				}
				for k < len(line) && (line[k] == ' ' || line[k] == '\t') {
					k++
				}
				start := k
				switch {
				case k < len(line) && (line[k] == '\'' || line[k] == '"'):
					q := line[k]
					end := strings.IndexByte(line[k+1:], q)
					if end < 0 {
						return cmd, nil, false
					}
					p.delim, p.quoted = line[k+1:k+1+end], true
					k = k + 1 + end + 1
				case k < len(line) && line[k] == '\\':
					k++
					start = k
					for k < len(line) && hereDocDelimRe.MatchString(line[k:k+1]) {
						k++
					}
					p.delim, p.quoted = line[start:k], true
				default:
					for k < len(line) && hereDocDelimRe.MatchString(line[k:k+1]) {
						k++
					}
					p.delim = line[start:k]
				}
				if !hereDocDelimRe.MatchString(p.delim) {
					return cmd, nil, false
				}
				if k < len(line) && strings.IndexByte(" \t\n;&|)<>", line[k]) < 0 {
					return cmd, nil, false // E"OF" and other glued forms
				}
				due = append(due, p)
				j = k - 1
			}
		}
		out.WriteString(line)
		if len(due) == 0 {
			continue
		}
		if single || double || back || subst > 0 || strings.HasSuffix(line, "\\\n") || !strings.HasSuffix(line, "\n") {
			return cmd, nil, false
		}
		for _, p := range due {
			var body strings.Builder
			found := false
			for i < len(lines) {
				// One line as the shell reads it: in an expanding body a
				// backslash-newline joins the next line, and the closing
				// line is matched on the joined line (hereDocContinues).
				l := lines[i]
				i++
				cmp := strings.TrimSuffix(l, "\n")
				for !p.quoted && hereDocContinues(cmp) && strings.HasSuffix(l, "\n") && i < len(lines) {
					cmp = cmp[:len(cmp)-1] + strings.TrimSuffix(lines[i], "\n")
					l += lines[i]
					i++
				}
				if p.stripTabs {
					cmp = strings.TrimLeft(cmp, "\t")
				}
				if cmp == p.delim {
					found = true
					break
				}
				body.WriteString(l)
			}
			if !found {
				return cmd, nil, false
			}
			docs = append(docs, hereDoc{body: body.String(), expands: !p.quoted, stripTabs: p.stripTabs})
		}
	}
	if single || double {
		return cmd, nil, false
	}
	return out.String(), docs, true
}
