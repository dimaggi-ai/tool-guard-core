package engine

import (
	"path/filepath"
	"strings"
)

// xargs and GNU parallel turn the text they read on standard input into
// words of the command they run, or, for parallel with no command, into
// the commands themselves. The guard reads that text with one model,
// guardItems, for each kind of standard input:
//
//   - fetched text: the words are marked as fetched (guardStdinItems), so a
//     shell, eval or source that runs them is denied;
//   - text the guard can read (guardProducerText): the commands are built
//     as xargs and parallel build them and checked as written: `echo
//     'make test' | xargs -I{} sh -c '{}'` is sh -c 'make test';
//   - any other text: the words are unknown, so a program name or a shell
//     text made only of them asks, as `cat f | sh` does.

// guardStdinItems is the variable that stands for the words xargs or GNU
// parallel reads on standard input.
const guardStdinItems = "_tg_stdin_items"

// guardStdinItemsWord is a word that expands guardStdinItems.
var guardStdinItemsWord = shellToken{kind: tokWord, raw: `"$` + guardStdinItems + `"`, unresolved: true}

// guardItemsMax is the number of lines or words of a literal input the
// guard builds commands from.
const guardItemsMax = 64

// guardItemsCall is a call of xargs or GNU parallel that reads its words
// on standard input.
type guardItemsCall struct {
	// cmd are the words of the command it runs, with no options of its
	// own: empty when it names none.
	cmd []shellToken
	// repl is the replacement string (xargs -I R, -i, --replace, BSD -J;
	// parallel -I R). parallel also replaces {} and the other {…}
	// strings.
	repl     string
	parallel bool
	// whole: xargs splits its input at NUL bytes (-0) or at a delimiter
	// (-d), not at blanks.
	whole bool
}

// guardParallelRepl matches the replacement strings of GNU parallel: {},
// {.}, {/}, {//}, {/.}, {#}, {%} and their positional forms {1}, {1.}. A
// {=PERL=} expression runs Perl on the word; it is matched too.
var guardParallelRepl = lazyRegexp(`\{[0-9]*(?:\.|/|//|/\.|#|%)?\}|\{=.*?=\}`)

// holds reports whether a word of the command holds the replacement
// string.
func (c guardItemsCall) holds(w shellToken) bool {
	if c.repl != "" && (strings.Contains(w.value, c.repl) || strings.Contains(w.raw, c.repl)) {
		return true
	}
	return c.parallel && strings.Contains(w.value, "{") && strings.Contains(w.value, "}")
}

// replace returns the value of w with each replacement string replaced by
// item.
func (c guardItemsCall) replace(v, item string) string {
	if c.repl != "" {
		return strings.ReplaceAll(v, c.repl, item)
	}
	return guardParallelRepl.ReplaceAllLiteralString(v, item)
}

// guardItems checks what xargs or parallel runs with the text in on its
// standard input (see above).
func (g *guardFlow) items(words []shellToken, in guardPipeIn) {
	if !in.piped {
		return
	}
	call, ok := guardStdinCall(words)
	if !ok {
		return
	}
	items := in
	items.piped, items.fetched, items.literal, items.hasLiteral = false, false, "", false
	switch {
	case in.fetched:
		items.vars = map[string]bool{guardStdinItems: true}
		for v := range in.vars {
			items.vars[v] = true
		}
		if argv, ok := call.argv(guardStdinItemsWord, true); ok {
			guardWords(argv, g.cwd, g.depth, items, g.res)
		}
	case in.hasLiteral:
		for _, text := range call.texts(in.literal) {
			r := guardTextIn(text, g.cwd, g.depth+1, guardStream{}, g.vars, g.names)
			g.res.raise(r.verdict, r.reason)
		}
	default:
		if argv, ok := call.argv(guardStdinItemsWord, false); ok {
			guardWords(argv, g.cwd, g.depth, items, g.res)
		}
	}
}

// argv returns the words of the command with item in place of the words
// read on standard input: in place of each word that holds the
// replacement string, or after the last word when there is none (xargs
// without -I, parallel). parallel with no command runs the item as the
// command; xargs with none runs echo, so ok is false.
//
// whole: a word that holds the replacement string becomes item, as a
// fetched word is fetched whatever text is around it. Otherwise only the
// replacement string becomes the expansion of item (sh -c 'gofmt -l {}'
// is sh -c 'gofmt -l "$_tg_stdin_items"'), and a word that is only the
// replacement string stays unknown.
func (c guardItemsCall) argv(item shellToken, whole bool) ([]shellToken, bool) {
	if len(c.cmd) == 0 {
		if c.parallel {
			return []shellToken{item}, true
		}
		return nil, false
	}
	argv := make([]shellToken, 0, len(c.cmd)+1)
	placed := false
	for _, w := range c.cmd {
		if !c.holds(w) {
			argv = append(argv, w)
			continue
		}
		placed = true
		if whole || w.unresolved {
			argv = append(argv, item)
			continue
		}
		v := c.replace(w.value, item.raw)
		if strings.TrimSpace(c.replace(w.value, "")) == "" {
			argv = append(argv, item)
			continue
		}
		argv = append(argv, shellToken{kind: tokWord, value: v, raw: guardShellQuote(v)})
	}
	if !placed && (c.repl == "" || c.parallel) {
		argv = append(argv, item)
	}
	return argv, true
}

// texts returns the command texts xargs or parallel runs with the literal
// text on standard input. xargs -I and parallel take one line per command;
// xargs without -I appends the blank-separated words of the input (with
// -0 or -d, the whole input as one word, and each line as one word, since
// the guard does not read the delimiter). parallel joins the words of its
// command into a shell text and quotes the item in it, except when the
// command is only a replacement string; with no command each line is a
// command.
func (c guardItemsCall) texts(literal string) []string {
	var lines []string
	for _, l := range strings.Split(literal, "\n") {
		if l = strings.TrimLeft(l, " \t"); l != "" {
			lines = append(lines, l)
		}
		if len(lines) == guardItemsMax {
			break
		}
	}
	var out []string
	if c.parallel {
		for _, l := range lines {
			if len(c.cmd) == 0 || len(c.cmd) == 1 && strings.TrimSpace(c.replace(c.cmd[0].value, "")) == "" && c.holds(c.cmd[0]) {
				out = append(out, l)
				continue
			}
			parts := make([]string, 0, len(c.cmd)+1)
			placed := false
			for _, w := range c.cmd {
				if c.holds(w) {
					placed = true
					parts = append(parts, c.replace(w.value, guardShellQuote(l)))
					continue
				}
				parts = append(parts, w.value)
			}
			if !placed {
				parts = append(parts, guardShellQuote(l))
			}
			out = append(out, strings.Join(parts, " "))
		}
		return out
	}
	if len(c.cmd) == 0 {
		return nil // xargs runs echo
	}
	join := func(argv []string) string {
		q := make([]string, len(argv))
		for i, a := range argv {
			q[i] = guardShellQuote(a)
		}
		return strings.Join(q, " ")
	}
	cmd := wordValues(c.cmd)
	if c.repl != "" {
		for _, l := range lines {
			argv := make([]string, len(cmd))
			for i, w := range c.cmd {
				argv[i] = cmd[i]
				if c.holds(w) {
					argv[i] = c.replace(cmd[i], l)
				}
			}
			out = append(out, join(argv))
		}
		return out
	}
	if c.whole {
		out = append(out, join(append(append([]string(nil), cmd...), strings.TrimSuffix(literal, "\n"))))
		for _, l := range lines {
			out = append(out, join(append(append([]string(nil), cmd...), l)))
		}
		return out
	}
	var items []string
	for _, t := range tokenizeShell(strings.ReplaceAll(literal, "\n", " ")) {
		if t.kind == tokWord && len(items) < guardItemsMax {
			items = append(items, t.value)
		}
	}
	return []string{join(append(append([]string(nil), cmd...), items...))}
}

// guardStdinCall reads a call of xargs or GNU parallel that takes its
// words from standard input. ok is false when the command runs under
// neither, or the words come from elsewhere: xargs -a FILE, parallel :::
// ARGS or :::: FILE, parallel --pipe (which passes the input to the
// command's standard input).
func guardStdinCall(words []shellToken) (guardItemsCall, bool) {
	rest, _ := guardUnwrap(words)
	head := words[:len(words)-len(rest)]
	k := -1
	for i, w := range head {
		if b := filepath.Base(zshCommandName(w.value)); !w.unresolved && (b == "xargs" || b == "parallel") {
			k = i
			break
		}
	}
	if k < 0 {
		// parallel with nothing after its options is not peeled.
		if r := stripShellGrammar(rest); len(r) > 0 && !r[0].unresolved && filepath.Base(zshCommandName(r[0].value)) == "parallel" {
			return guardParallelCall(r[1:])
		}
		return guardItemsCall{}, false
	}
	if filepath.Base(zshCommandName(head[k].value)) == "parallel" {
		return guardParallelCall(words[k+1:])
	}
	return guardXargsCall(words[k+1:])
}

// guardXargsCall reads xargs [OPTIONS] [COMMAND [ARGS]] (GNU and BSD).
func guardXargsCall(args []shellToken) (guardItemsCall, bool) {
	valOpts := wrapperValueOpts["xargs"]
	var c guardItemsCall
	i := 0
	for i < len(args) {
		a := args[i]
		v := a.value
		if a.unresolved {
			break
		}
		switch {
		case v == "--":
			c.cmd = args[i+1:]
			return c, true
		case v == "-a" || v == "--arg-file" || strings.HasPrefix(v, "--arg-file="):
			return c, false
		case v == "-I" || v == "-J":
			if i+1 < len(args) {
				c.repl = args[i+1].value
			}
			i += 2
		case v == "--replace":
			c.repl = "{}"
			i++
		case strings.HasPrefix(v, "--replace="):
			c.repl = strings.TrimPrefix(v, "--replace=")
			i++
		case v == "--null" || v == "--delimiter" || strings.HasPrefix(v, "--delimiter="):
			c.whole = true
			if v == "--delimiter" {
				i++
			}
			i++
		case valOpts[v]:
			c.whole = c.whole || v == "-d"
			i += 2
		case strings.HasPrefix(v, "--"):
			i++
		case strings.HasPrefix(v, "-") && len(v) > 1:
			// A bundle of short options: a letter that takes a value
			// takes the rest of the word, or the next word when it is
			// the last letter.
			i++
			for j := 1; j < len(v); j++ {
				l := v[j : j+1]
				if l == "a" {
					return c, false
				}
				if l == "0" || l == "d" {
					c.whole = true
				}
				if l == "i" || l == "l" || l == "e" {
					if l == "i" {
						c.repl = "{}"
						if j+1 < len(v) {
							c.repl = v[j+1:]
						}
					}
					break
				}
				if valOpts["-"+l] || l == "J" {
					val := v[j+1:]
					if val == "" && i < len(args) {
						val = args[i].value
						i++
					}
					if l == "I" || l == "J" {
						c.repl = val
					}
					break
				}
			}
		default:
			c.cmd = args[i:]
			return c, true
		}
	}
	c.cmd = args[i:]
	return c, true
}

// guardParallelCall reads GNU parallel [OPTIONS] [COMMAND [ARGS]].
func guardParallelCall(args []shellToken) (guardItemsCall, bool) {
	c := guardItemsCall{parallel: true}
	for _, a := range args {
		switch a.value {
		case ":::", ":::+":
			return c, false
		}
	}
	for k, a := range args {
		if a.value == "::::" || a.value == "::::+" {
			// :::: FILE reads the words from FILE; "-" is standard input.
			if k+1 >= len(args) || args[k+1].value != "-" && !guardStdinPath(args[k+1].value) {
				return c, false
			}
			args = args[:k]
			break
		}
	}
	i := 0
	for i < len(args) {
		a := args[i]
		v := a.value
		switch {
		case a.unresolved:
			c.cmd = args[i:]
			return c, true
		case v == "--":
			c.cmd = args[i+1:]
			return c, true
		case v == "--pipe" || v == "--pipepart":
			return c, false
		case v == "-a" || v == "--arg-file" || v == "--a":
			if i+1 < len(args) && args[i+1].value != "-" && !guardStdinPath(args[i+1].value) {
				return c, false
			}
			i += 2
		case v == "-I":
			if i+1 < len(args) {
				c.repl = args[i+1].value
			}
			i += 2
		case strings.HasPrefix(v, "-I"):
			c.repl = v[2:]
			i++
		case v == "--replace" || v == "-i":
			c.repl = "{}"
			i++
		case strings.HasPrefix(v, "--replace="):
			c.repl = strings.TrimPrefix(v, "--replace=")
			i++
		case parallelValueOpts[v]:
			i += 2
		case strings.HasPrefix(v, "-"):
			i++
		default:
			c.cmd = args[i:]
			return c, true
		}
	}
	return c, true
}
