package engine

import (
	"path/filepath"
	"regexp"
	"strings"
)

// Variables and the exported environment along one command text.
//
// A value the text assigns reaches a later command through a variable
// (f=s.sh; sh "$f"; E='…'; export GH_EDITOR="$E") or through the
// environment the later command inherits (export BASH_ENV=…; bash run.sh).
// guardFlow follows both:
//
//   - known holds the variables whose value the guard reads: assigned once
//     in the whole text, by a plain assignment or a declaration, to a value
//     with no expansion the guard cannot read. Each later word that expands
//     one ($NAME, ${NAME}) is read with the value in place, so every check
//     sees the value as if it were written there.
//   - guardNames.exports holds the assignments the text exports (export,
//     declare -x, typeset -x, local -x, set -a, and a plain assignment to a
//     variable a program reads, which may already be exported). Each later
//     command, in the text or in a shell it starts, is checked with them as
//     part of its environment, so a value the guard cannot read asks when the
//     program reads the variable.

// guardExportsMax is the number of exported assignments one command text
// carries.
const guardExportsMax = 64

// guardAssignCounts counts, for each variable name, the commands of the
// flow l that may give it a value: assignments in any word, the names in
// the words of a builtin that can assign one (read, printf -v, unset,
// trap), the names of for and select, and the names a declaration resets
// (local NAME).
// all reports a command that can assign any name: let, arithmetic, a
// declaration of a name reference, and eval, source or . in a loop, where
// it may run before a use the loop repeats. Outside a loop guardFlow.simple
// forgets the values after eval, source and . (forgetVars).
func guardAssignCounts(text string, l *flowList) (counts map[string]int, all bool) {
	counts = map[string]int{}
	if strings.Contains(text, "((") || strings.Contains(text, "$[") {
		all = true
	}
	for _, m := range guardDefaultAssignRe.FindAllStringSubmatch(text, -1) {
		counts[m[1]]++
	}
	var list func(l *flowList, depth int, loop bool)
	var cmd func(c *flowCmd, depth int, loop bool)
	list = func(l *flowList, depth int, loop bool) {
		if l == nil || depth > flowMaxNest {
			return
		}
		for _, p := range l.pipes {
			for _, c := range p.cmds {
				cmd(c, depth+1, loop)
			}
		}
	}
	cmd = func(c *flowCmd, depth int, loop bool) {
		if c == nil {
			return
		}
		if c.fn != "" {
			cmd(c.def, depth+1, loop)
			return
		}
		switch c.kind {
		case "for", "select", "while", "until":
			loop = true
		}
		if (c.kind == "for" || c.kind == "select") && len(c.head) > 0 {
			counts[c.head[0].value]++
		}
		words := commandWords(c.toks)
		for _, w := range words {
			if name, ok := guardAssignName(w); ok {
				counts[name]++
			}
		}
		rest, _ := guardUnwrap(stripShellGrammar(words))
		if len(rest) > 0 && !rest[0].unresolved {
			prog := filepath.Base(rest[0].value)
			args := rest[1:]
			switch prog {
			case "eval", "source", ".":
				all = all || loop
			case "let":
				all = true
			case "local", "declare", "typeset", "integer", "float":
				for _, a := range args {
					if strings.HasPrefix(a.value, "-") && strings.Contains(a.value, "n") {
						all = true
					}
					if !a.unresolved && guardIsName(a.value) {
						counts[a.value]++
					}
				}
			default:
				// A builtin that may assign a name its words give (read
				// NAME, printf -v NAME, trap 'read NAME' EXIT): every name
				// in its words counts, and so does every name an option
				// ends with (read -rad, wait -pf), as assignWordPlain
				// reads them.
				if !assignShellWords[prog] || assignHarmlessBuiltins[prog] || flowDeclarations[prog] {
					break
				}
				for _, a := range args {
					guardCountNames(a.value, counts)
				}
			}
		}
		list(c.body, depth, loop)
		for _, pr := range c.procs {
			list(pr.list, depth, loop)
		}
	}
	list(l, 0, false)
	return counts, all
}

// guardCountNames counts each name in the word w, and in an option (-rad)
// each name its letters end with (rad, ad, d).
func guardCountNames(w string, counts map[string]int) {
	for i := 0; i < len(w); i++ {
		if !isNameStart(w[i]) || i > 0 && isNameChar(w[i-1]) {
			continue
		}
		j := i
		for j < len(w) && isNameChar(w[j]) {
			j++
		}
		counts[w[i:j]]++
		i = j - 1
	}
	if strings.HasPrefix(w, "-") || strings.HasPrefix(w, "+") {
		for i := 2; i < len(w); i++ {
			if guardIsName(w[i:]) {
				counts[w[i:]]++
			}
		}
	}
}

// guardDefaultAssignRe finds ${NAME=WORD} and ${NAME:=WORD}, which assign
// NAME when it is unset or empty.
var guardDefaultAssignRe = regexp.MustCompile(`\$\{(\w+):{0,2}=`)

// guardEnvTracked reports whether a program the guard knows reads the
// variable name for a command it runs or a file it loads.
func guardEnvTracked(name string) bool {
	if _, ok := guardLoadEnv[name]; ok {
		return true
	}
	if _, ok := commandEnvLookup(name); ok {
		return true
	}
	return strings.HasPrefix(name, "GIT_")
}

// export records an exported assignment NAME=VALUE for the commands after
// it, when a program reads NAME.
func (n *guardNames) export(w shellToken) {
	name, ok := guardAssignName(w)
	if n == nil || !ok || !guardEnvTracked(name) || len(n.exports) >= guardExportsMax {
		return
	}
	for _, e := range n.exports {
		if !e.gone && e.w.raw == w.raw && e.w.marked == w.marked && e.w.value == w.value {
			return
		}
	}
	n.exports = append(n.exports, &guardExport{w: w})
}

// unexport drops the exported assignments of the variable name (unset
// NAME).
func (n *guardNames) unexport(name string) {
	if n == nil {
		return
	}
	for _, e := range n.exports {
		if en, ok := guardAssignName(e.w); ok && en == name {
			e.gone = true
		}
	}
}

// keepUnsets returns a function that brings back the exported assignments
// an unset removed after the call: the end of a subshell.
func (n *guardNames) keepUnsets() func() {
	if n == nil {
		return func() {}
	}
	var live []*guardExport
	for _, e := range n.exports {
		if !e.gone {
			live = append(live, e)
		}
	}
	return func() {
		for _, e := range live {
			e.gone = false
		}
	}
}

// exportedEnv returns the exported assignments of the text before a
// command whose own environment is env: those env does not set again, and
// not those whose own value the guard is checking (EDITOR=vim: the vim it
// runs inherits EDITOR, which would be checked again without end). done
// ends the check of the returned values.
func (n *guardNames) exportedEnv(env []shellToken) (out []shellToken, done func()) {
	if n == nil || len(n.exports) == 0 {
		return nil, func() {}
	}
	set := map[string]bool{}
	for _, w := range env {
		if name, _, ok := strings.Cut(w.value, "="); ok {
			set[name] = true
		}
	}
	var held []*guardExport
	for _, e := range n.exports {
		if name, ok := guardAssignName(e.w); ok && !e.gone && !set[name] && e.judging == 0 {
			out = append(out, e.w)
			held = append(held, e)
			e.judging++
		}
	}
	return out, func() {
		for _, e := range held {
			e.judging--
		}
	}
}

// noteAssigns records what the simple command cw assigns, when it is a
// plain assignment or a declaration: the values of the variables the guard
// can read, and the assignments the commands after it inherit. words are
// its words after the assignments and the shell grammar. An assignment
// before a command (X=1 cmd) is in the environment of that command only.
//
// A plain assignment (NAME=VALUE; set -a; NAME=VALUE; declare NAME=VALUE)
// of a variable a program reads is carried like an exported one: the
// variable may already be in the environment the text inherits, and then
// the new value is exported. export -n NAME=VALUE is not carried: it takes
// the export away.
func (g *guardFlow) noteAssigns(cw, words []shellToken) {
	assigns := cw[:len(cw)-len(stripShellGrammar(cw))]
	if len(words) == 0 {
		for _, w := range assigns {
			g.setVar(w, true)
		}
		return
	}
	rest, _ := guardUnwrap(words)
	if len(rest) == 0 || rest[0].unresolved {
		return
	}
	prog := filepath.Base(rest[0].value)
	if prog == "unset" {
		// unset NAME, unset -v NAME: the commands after it do not inherit
		// NAME. unset -f removes functions.
		for _, a := range rest[1:] {
			if strings.HasPrefix(a.value, "-") {
				if strings.Contains(a.value, "f") {
					return
				}
				continue
			}
			if !a.unresolved {
				g.names.unexport(a.value)
			}
		}
		return
	}
	if !flowDeclarations[prog] {
		return
	}
	args := rest[1:]
	carry, plain := true, true
	for _, a := range args {
		v := a.value
		if len(v) < 2 || v[0] != '-' && v[0] != '+' || strings.Contains(v, "=") {
			continue
		}
		if prog == "export" && v[0] == '-' && strings.Contains(v, "n") {
			carry = false
		}
		if prog != "export" && strings.ContainsAny(v, "aAilunI") {
			plain = false // arrays, integers, case changes, references
		}
	}
	for _, a := range args {
		if strings.HasPrefix(a.value, "-") || strings.HasPrefix(a.value, "+") {
			continue
		}
		if _, ok := guardAssignName(a); !ok && carry {
			// A declaration reads NAME=VALUE after expansion: export
			// $'BASH_ENV'=e.sh assigns BASH_ENV. A name the guard cannot
			// read (export $v, export "$n=x") may be any variable.
			if a.unresolved {
				g.names.exportUnread = true
				continue
			}
			if name, val, eq := strings.Cut(a.value, "="); eq && guardIsName(name) && a.raw != a.value {
				a = guardAssignWord(name, val)
			}
		}
		if _, ok := guardAssignName(a); ok {
			if plain {
				g.setVar(a, carry)
			} else if carry {
				g.names.export(a)
			}
			continue
		}
		if last, ok := g.lastAssign[a.value]; ok && carry && prog == "export" && !a.unresolved {
			// export NAME: the value NAME holds by now (after export -n).
			g.names.export(last)
		} else if carry && !a.unresolved && guardIsName(a.value) && g.assignCounts[a.value] > 0 {
			// export NAME after read NAME, printf -v NAME or for NAME in:
			// the text gave NAME a value the guard does not read.
			g.names.export(guardAssignWord(a.value, "\"$"+guardUnreadVar+"\""))
		}
	}
}

// guardUnreadVar is a variable name no text uses: a value that expands it
// is one the guard cannot read.
const guardUnreadVar = "__tool_guard_unread_value"

// guardAssignWord is the word NAME=VALUE, with VALUE written as shell text
// when it starts with a quote ("$x") and quoted as a literal otherwise.
func guardAssignWord(name, val string) shellToken {
	text := name + "=" + guardShellQuote(val)
	if strings.HasPrefix(val, "\"") {
		text = name + "=" + val
	}
	for _, t := range tokenizeShell(text) {
		if t.kind == tokWord {
			return t
		}
	}
	return plainWord(text)
}

// setVar records the assignment word w: its value when the guard can read
// it and the text assigns the name once, the word for a later export NAME,
// and, with carry, the assignment for the commands after it when a program
// reads the name.
func (g *guardFlow) setVar(w shellToken, carry bool) {
	name, ok := guardAssignName(w)
	if !ok {
		return
	}
	g.lastAssign[name] = w
	if carry {
		g.names.export(w)
	}
	head := w.raw[:strings.IndexByte(w.raw, '=')]
	if head != name || g.assignAll || g.assignCounts[name] != 1 || assignSpecialName(name) {
		return // NAME+=, NAME[i]=, or a name assigned more than once
	}
	v, ok := guardWordAfter(w, name+"=")
	if !ok || v.unresolved || strings.HasPrefix(v.raw, "(") || strings.Contains(v.value, "~") ||
		strings.ContainsRune(v.value, shellUnresolvedMark) {
		return
	}
	g.known[name] = v.value
}

// forgetVars forgets the values of the variables after a command that can
// assign any of them (eval TEXT, source FILE, . FILE): a later use is read
// as an expansion the guard cannot read.
func (g *guardFlow) forgetVars(words []shellToken) {
	rest, _ := guardUnwrap(words)
	if len(rest) == 0 {
		return
	}
	if p := filepath.Base(rest[0].value); rest[0].unresolved || p == "eval" || p == "source" || p == "." {
		g.assignAll = true
		clear(g.known)
	}
}

// resolveCmd returns c with each use of a variable of known in its words
// read with the value (guardResolveWord), or c itself when it has none.
func (g *guardFlow) resolveCmd(c *flowCmd) *flowCmd {
	if len(g.known) == 0 {
		return c
	}
	toks, a := g.resolveToks(c.toks)
	head, b := g.resolveToks(c.head)
	if !a && !b {
		return c
	}
	cc := *c
	cc.toks, cc.head = toks, head
	return &cc
}

func (g *guardFlow) resolveToks(toks []shellToken) ([]shellToken, bool) {
	var out []shellToken
	for k, t := range toks {
		r, ok := guardResolveWord(t, g.known, !g.ifsSet)
		if !ok {
			continue
		}
		if out == nil {
			out = make([]shellToken, len(toks))
			copy(out, toks)
		}
		out[k] = r
	}
	if out == nil {
		return toks, false
	}
	return out, true
}

// guardResolveWord returns the word t with each $NAME and ${NAME} of a
// variable in known replaced by its value, read again as a word. A use in
// single quotes is text; a use in double quotes takes the value as it is.
// An unquoted use is replaced only when the value is one word with no glob
// character and IFS is the default (split): otherwise the shell would split
// or expand it. ok is false when the word has no use to replace, or when it
// holds a command substitution, a backquote or ANSI-C quoting, which the
// replacement does not read.
func guardResolveWord(t shellToken, known map[string]string, split bool) (shellToken, bool) {
	raw := t.raw
	if t.kind != tokWord || !strings.Contains(raw, "$") || strings.Contains(raw, "$(") ||
		strings.Contains(raw, "$'") || strings.Contains(raw, "`") {
		return t, false
	}
	var b strings.Builder
	changed, single, double := false, false, false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case single:
			single = c != '\''
		case c == '\\' && i+1 < len(raw):
			b.WriteByte(c)
			i++
			c = raw[i]
		case c == '\'' && !double:
			single = true
		case c == '"':
			double = !double
		case c == '$':
			name, n := guardVarUse(raw[i+1:])
			val, ok := known[name]
			if !ok || i+1+n < len(raw) && raw[i+1+n] == '[' {
				break
			}
			switch {
			case double:
				b.WriteString(guardDoubleQuoteEscape(val))
			case split && val != "" && !strings.ContainsAny(val, " \t\n*?[]{}"):
				b.WriteString(shellQuoteWord(val))
			default:
				b.WriteByte(c)
				continue
			}
			i += n
			changed = true
			continue
		}
		b.WriteByte(c)
	}
	if !changed {
		return t, false
	}
	toks := tokenizeShell(b.String())
	if len(toks) != 1 || toks[0].kind != tokWord {
		return t, false
	}
	return toks[0], true
}

// guardVarUse reads the name of a use $NAME or ${NAME} from s, the text
// after the "$", and returns it with the length of the use after the "$".
// It returns "" for any other expansion (${NAME:-WORD}, $1, $@).
func guardVarUse(s string) (string, int) {
	if strings.HasPrefix(s, "{") {
		end := strings.IndexByte(s, '}')
		if end > 1 && guardIsName(s[1:end]) {
			return s[1:end], end + 1
		}
		return "", 0
	}
	n := 0
	for n < len(s) && (s[n] == '_' || s[n] >= 'a' && s[n] <= 'z' || s[n] >= 'A' && s[n] <= 'Z' ||
		n > 0 && s[n] >= '0' && s[n] <= '9') {
		n++
	}
	return s[:n], n
}

// guardDoubleQuoteEscape writes s so that it reads as s inside double
// quotes.
func guardDoubleQuoteEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if strings.IndexByte("\\\"$`", s[i]) >= 0 {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
