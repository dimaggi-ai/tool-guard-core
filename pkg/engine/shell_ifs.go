package engine

import (
	"strconv"
	"strings"
)

// Field splitting on IFS.
//
// bash splits the result of an unquoted expansion into words at the
// characters of IFS. With the default IFS (space, tab, newline) the word
// mkfs.ext4${IFS}/dev/sda1 runs mkfs.ext4 with the argument /dev/sda1, and a
// reader that kept it as one word saw a program named "mkfs.ext4/dev/sda1"
// (filepath.Base: "sda1"). The tokenizer therefore evaluates an unquoted
// expansion of IFS itself ($IFS, ${IFS}, ${IFS:0:1}, ${IFS%?}, ...) and splits
// the word there, so every reader sees the words bash runs.
//
// The value of IFS comes from the text: a shell starts with the default
// value (bash, dash and zsh ignore an IFS in the environment), and every
// literal IFS=VALUE word in the text is a value it may hold. The text is
// tokenized once for each value; when the words differ, or when the text
// changes IFS in a way the guard cannot read (IFS+=, read IFS, eval
// "IFS=...", an IFS=$(...) value), each split expansion is left unresolved
// and its word is marked ifsUnknown, which the guard asks about.
//
// A word is not split where bash does not split it: an assignment word at
// the start of a command or after a declaration builtin, the operand of a
// redirection (a here-string included), the word after case, and the words
// of [[ ... ]]. There the expansion stays unresolved, as before.

// ifsState is one value IFS may hold. set is false after unset IFS: the
// expansion is empty, and fields split at the default characters.
type ifsState struct {
	set   bool
	value string
	// unknown: the value cannot be read; split expansions stay unresolved.
	unknown bool
}

var ifsDefault = ifsState{set: true, value: " \t\n"}

// splitChars returns the characters that split a field.
func (s ifsState) splitChars() string {
	if !s.set {
		return ifsDefault.value
	}
	return s.value
}

// tokenizeShellMode lexes cmd under each value IFS may hold (see above).
func tokenizeShellMode(cmd string, zsh bool) []shellToken {
	if !strings.Contains(cmd, "IFS") {
		return lexShell(cmd, zsh, ifsDefault)
	}
	unknown := lexShell(cmd, zsh, ifsState{unknown: true})
	states, ok := ifsStates(unknown)
	if !ok {
		return unknown
	}
	first := lexShell(cmd, zsh, states[0])
	for _, s := range states[1:] {
		if !tokensEqual(first, lexShell(cmd, zsh, s)) {
			return unknown
		}
	}
	return first
}

func tokensEqual(a, b []shellToken) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ifsDeclProgs name the builtins whose bare NAME operand declares, exports
// or unsets the variable without reading a value into it.
var ifsDeclProgs = map[string]bool{
	"unset": true, "local": true, "declare": true, "typeset": true,
	"export": true, "readonly": true,
}

// ifsStates returns the values IFS may hold in the text, the default first:
// each literal IFS=VALUE (textVarValues), and the unset state after unset
// IFS or local IFS. ok is false when the text changes IFS in a way the
// guard cannot read.
func ifsStates(toks []shellToken) (states []ifsState, ok bool) {
	vals, unset, ok := textVarValues(toks, "IFS")
	if !ok {
		return nil, false
	}
	states = []ifsState{ifsDefault}
	add := func(s ifsState) {
		for _, o := range states {
			if o == s {
				return
			}
		}
		states = append(states, s)
	}
	for _, v := range vals {
		add(ifsState{set: true, value: v})
	}
	if unset {
		add(ifsState{})
	}
	return states, true
}

// shellAssignRe matches a word that assigns a variable (NAME=, NAME+=,
// NAME[i]=) when it stands before the program.
var shellAssignRe = lazyRegexp(`^[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?\+?=`)

// nameOnlyExpanded reports whether every mention of the variable name in
// raw is an expansion that does not assign it: $IFS, ${IFS}, ${#IFS},
// ${IFS:-x}, but not IFS=x, read IFS, ${IFS:=x} or ${IFS=x}.
func nameOnlyExpanded(raw, name string) bool {
	for k := 0; k < len(raw); k++ {
		if !strings.HasPrefix(raw[k:], name) {
			continue
		}
		end := k + len(name)
		if (k > 0 && isNameChar(raw[k-1])) || (end < len(raw) && isNameChar(raw[end])) {
			continue
		}
		j := k - 1
		brace := false
		for j >= 0 && (raw[j] == '#' || raw[j] == '!' || isZshParamFlag(raw[j])) {
			j--
		}
		if j >= 0 && raw[j] == ')' {
			// zsh flags: ${(e)x}, ${(%%)x}.
			if o := strings.LastIndexByte(raw[:j], '('); o > 0 && raw[o-1] == '{' {
				j = o - 1
			}
		}
		if j >= 0 && raw[j] == '{' {
			brace = true
			j--
		}
		if j < 0 || raw[j] != '$' {
			return false
		}
		if brace && (strings.HasPrefix(raw[end:], "=") || strings.HasPrefix(raw[end:], ":=")) {
			return false
		}
	}
	return true
}

// ifsExpansionAt reads an unquoted expansion of IFS that starts at the '$'
// at cmd[i]. isIFS is false when the expansion is not one of IFS; then the
// caller reads it as before. When it is, end is the index past it, and
// val is its value under s; ok is false when the guard cannot compute it.
func ifsExpansionAt(cmd string, i int, s ifsState) (end int, val string, isIFS, ok bool) {
	rest := cmd[i+1:]
	if strings.HasPrefix(rest, "IFS") && (len(rest) == 3 || !isNameChar(rest[3])) {
		return i + 4, ifsValue(s), true, !s.unknown
	}
	// zsh $=IFS and ${=IFS} split in zsh only; ${(f)IFS} carries flags.
	if len(rest) > 0 && isZshParamFlag(rest[0]) {
		j := 0
		for j < len(rest) && isZshParamFlag(rest[j]) {
			j++
		}
		if strings.HasPrefix(rest[j:], "IFS") && (len(rest) == j+3 || !isNameChar(rest[j+3])) {
			return i + 1 + j + 3, "", true, false
		}
		return 0, "", false, false
	}
	if !strings.HasPrefix(rest, "{") {
		return 0, "", false, false
	}
	end = skipParamExpansion(cmd, i+1)
	if end > len(cmd) || cmd[end-1] != '}' {
		return 0, "", false, false
	}
	inner := cmd[i+2 : end-1]
	switch {
	case inner == "#IFS":
		if s.unknown {
			return end, "", true, false
		}
		return end, strconv.Itoa(len(ifsValue(s))), true, true
	case strings.HasPrefix(inner, "(") || strings.HasPrefix(inner, "="):
		if strings.Contains(inner, "IFS") {
			return end, "", true, false
		}
		return 0, "", false, false
	case !strings.HasPrefix(inner, "IFS") || (len(inner) > 3 && isNameChar(inner[3])):
		return 0, "", false, false
	}
	if s.unknown {
		return end, "", true, false
	}
	val, ok = ifsOperator(inner[3:], s)
	return end, val, true, ok
}

func ifsValue(s ifsState) string {
	if !s.set || s.unknown {
		return ""
	}
	return s.value
}

// ifsOperator applies the operator text op of ${IFS<op>} to the value of s.
func ifsOperator(op string, s ifsState) (string, bool) {
	v := ifsValue(s)
	for _, sub := range []string{"[0]", "[@]", "[*]"} {
		if strings.HasPrefix(op, sub) {
			op = op[len(sub):]
			break
		}
	}
	if op == "" {
		return v, true
	}
	colon := strings.HasPrefix(op, ":")
	word := func(n int) (string, bool) {
		w := op[n:]
		if strings.ContainsAny(w, "$`'\"\\{}") {
			return "", false
		}
		return w, true
	}
	present := s.set && (!colon || v != "")
	k := 1
	if colon {
		k = 2
	}
	if len(op) >= k {
		switch op[k-1] {
		case '-':
			w, ok := word(k)
			if present {
				return v, ok
			}
			return w, ok
		case '+':
			w, ok := word(k)
			if present {
				return w, ok
			}
			return "", ok
		case '=', '?':
			// := and = assign, :? and ? fail when the value is missing.
			if present {
				_, ok := word(k)
				return v, ok
			}
			return "", false
		}
	}
	switch {
	case colon:
		return ifsSubstring(v, op[1:])
	case strings.HasPrefix(op, "##"):
		return ifsTrim(v, op[2:], true, true)
	case strings.HasPrefix(op, "#"):
		return ifsTrim(v, op[1:], true, false)
	case strings.HasPrefix(op, "%%"):
		return ifsTrim(v, op[2:], false, true)
	case strings.HasPrefix(op, "%"):
		return ifsTrim(v, op[1:], false, false)
	case op == "^^":
		return strings.ToUpper(v), true
	case op == ",,":
		return strings.ToLower(v), true
	case op == "^" && v != "":
		return strings.ToUpper(v[:1]) + v[1:], true
	case op == "," && v != "":
		return strings.ToLower(v[:1]) + v[1:], true
	case op == "^" || op == ",":
		return v, true
	}
	return "", false
}

// ifsSubstring applies ${IFS:offset} and ${IFS:offset:length} with integer
// operands.
func ifsSubstring(v, spec string) (string, bool) {
	offs, lens, hasLen := strings.Cut(spec, ":")
	num := func(t string, empty int) (int, bool) {
		t = strings.TrimSpace(t)
		if t == "" {
			return empty, true
		}
		n, err := strconv.Atoi(t)
		return n, err == nil
	}
	off, ok := num(offs, 0)
	if !ok {
		return "", false
	}
	if off < 0 {
		off += len(v)
		if off < 0 {
			return "", true
		}
	}
	if off > len(v) {
		return "", true
	}
	out := v[off:]
	if !hasLen {
		return out, true
	}
	n, ok := num(lens, 0)
	if !ok {
		return "", false
	}
	if n < 0 {
		n += len(out)
		if n < 0 {
			return "", false
		}
	}
	if n < len(out) {
		out = out[:n]
	}
	return out, true
}

// ifsTrim removes the shortest or longest prefix or suffix of v that the
// pattern matches. Only literal characters, '?' and '*' are read.
func ifsTrim(v, pat string, prefix, longest bool) (string, bool) {
	if strings.ContainsAny(pat, "[]$`'\"\\{}()|@+!") {
		return "", false
	}
	cut := -1
	for n := 0; n <= len(v); n++ {
		part := v[len(v)-n:]
		if prefix {
			part = v[:n]
		}
		if globMatchSimple(pat, part) {
			cut = n
			if !longest {
				break
			}
		}
	}
	switch {
	case cut < 0:
		return v, true
	case prefix:
		return v[cut:], true
	}
	return v[:len(v)-cut], true
}

// globMatchSimple matches s against a pattern of literal characters, '?' and
// '*'.
func globMatchSimple(pat, s string) bool {
	if pat == "" {
		return s == ""
	}
	switch pat[0] {
	case '*':
		for k := 0; k <= len(s); k++ {
			if globMatchSimple(pat[1:], s[k:]) {
				return true
			}
		}
		return false
	case '?':
		return s != "" && globMatchSimple(pat[1:], s[1:])
	}
	return s != "" && s[0] == pat[0] && globMatchSimple(pat[1:], s[1:])
}

// plainParamName returns NAME for the expansion text $NAME or ${NAME}, and
// "" for any other expansion.
func plainParamName(exp string) string {
	name := strings.TrimPrefix(exp, "$")
	if strings.HasPrefix(name, "{") && strings.HasSuffix(name, "}") {
		name = name[1 : len(name)-1]
	}
	if name == "" || !isNameStart(name[0]) {
		return ""
	}
	for k := 1; k < len(name); k++ {
		if !isNameChar(name[k]) {
			return ""
		}
	}
	return name
}

// ifsIsSpace reports whether c is IFS white space: a space, tab or newline
// that is in IFS. Runs of it make one break; other IFS characters each end
// a field.
func ifsIsSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' }

// ifsDeclBuiltins are the builtins whose assignment arguments bash does not
// split.
var ifsDeclBuiltins = map[string]bool{
	"export": true, "declare": true, "typeset": true, "local": true, "readonly": true,
}

// ifsReservedWords keep the next word at the start of a command.
var ifsReservedWords = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "fi": true, "do": true,
	"done": true, "while": true, "until": true, "!": true, "{": true, "}": true,
	"time": true, "esac": true, "coproc": true,
}
