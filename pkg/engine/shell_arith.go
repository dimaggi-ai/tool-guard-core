package engine

import (
	"path"
	"strings"
)

// Arithmetic text. bash and zsh run a command substitution that stands in
// arithmetic text: $(( $(cmd) )), (( a[$(cmd)] )), $[ `cmd` ], let 'x=$(cmd)'.
// Arithmetic expands its text once more, after quote removal, so a quote
// does not keep a substitution from running there: (( '$(cmd)' )),
// a['$(cmd)']=1 and [[ 'a[$(cmd)]' -eq 1 ]] all run cmd. The readers below
// collect the substitutions of arithmetic text so every reader that walks
// extractCommandSubsts sees them.

// arithGroup reads the group that opens with "((" at s[i]. It is arithmetic
// when it closes with "))" and the inner "(" closes at the first of those,
// as bash reads it; otherwise $(( … ) …) is a command substitution whose
// command starts with a subshell. end is past the last ')'. A group that
// opens with one "(" is never arithmetic.
func arithGroup(s string, i int) (end int, arith bool) {
	end = skipCommandSubst(s, i)
	if i+1 >= len(s) || s[i+1] != '(' {
		return end, false
	}
	if end-i >= 4 && s[end-1] == ')' && s[end-2] == ')' && skipCommandSubst(s, i+1) == end-1 {
		return end, true
	}
	return end, false
}

// skipArithBracket returns the index of the ']' that closes the "[" at s[i]
// ($[ … ] or a subscript), or len(s). A bracket inside a substitution or an
// expansion does not count.
func skipArithBracket(s string, i int) int {
	depth := 0
	for i < len(s) {
		switch {
		case s[i] == '`':
			i = skipBacktick(s, i)
			continue
		case s[i] == '$' && i+1 < len(s) && s[i+1] == '(':
			i = skipCommandSubst(s, i+1)
			continue
		case s[i] == '$' && i+1 < len(s) && s[i+1] == '{':
			i = skipParamExpansion(s, i+1)
			continue
		case s[i] == '[':
			depth++
		case s[i] == ']':
			depth--
			if depth == 0 {
				return i
			}
		}
		i++
	}
	return i
}

// arithSubsts returns the command text of each substitution that runs when
// text is expanded as arithmetic. Quotes are plain characters there and a
// backslash drops only itself (a[\$(cmd)] runs cmd), so neither hides a
// substitution. Nested arithmetic is read the same way.
func arithSubsts(text string) []string {
	var out []string
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case c == '`':
			end := skipBacktick(text, i)
			if end-1 > i+1 {
				out = append(out, text[i+1:end-1])
			}
			i = end
		case c == '$' && i+1 < len(text) && text[i+1] == '(':
			end, arith := arithGroup(text, i+1)
			if arith {
				out = append(out, arithSubsts(text[i+3:end-2])...)
			} else if end-1 > i+2 {
				out = append(out, text[i+2:end-1])
			}
			i = end
		case c == '$' && i+1 < len(text) && text[i+1] == '[':
			end := skipArithBracket(text, i+1)
			out = append(out, arithSubsts(text[i+2:end])...)
			i = end + 1
		case c == '$' && i+1 < len(text) && text[i+1] == '{':
			end := skipParamExpansion(text, i+1)
			if end-1 > i+2 {
				out = append(out, arithSubsts(text[i+2:end-1])...)
			}
			i = end
		default:
			i++
		}
	}
	return out
}

// arithWordSubsts returns the substitutions that run when a quoted or
// escaped word is expanded as arithmetic. The tokenizer resolves the quotes
// of such a word, so its value holds the substitution as text:
//
//   - a subscript in any word, a['$(cmd)']=1, read 'a[$(cmd)]',
//     printf -v 'a[$(cmd)]', [[ -v 'a[$(cmd)]' ]]: bash evaluates the
//     subscript of an array name as arithmetic;
//   - every argument of let;
//   - the operands of -eq -ne -lt -le -gt -ge in [[ ]], test and [;
//   - the value assigned by declare -i, typeset -i, local -i and integer.
//
// A word whose substitution is unquoted is read by extractSubsts already;
// its value holds no substitution text, so nothing is read twice.
func arithWordSubsts(cmd string) []string {
	if !strings.ContainsAny(cmd, `'\`) || !strings.Contains(cmd, "$(") && !strings.Contains(cmd, "`") {
		return nil
	}
	var out []string
	for _, seg := range splitShellSegments(tokenizeShell(cmd)) {
		words := commandWords(seg)
		for _, w := range words {
			out = append(out, subscriptSubsts(w.value)...)
		}
		words = stripLeadingAssignments(words)
		if len(words) == 0 {
			continue
		}
		args := words[1:]
		switch path.Base(words[0].value) {
		case "let":
			for _, a := range args {
				out = append(out, arithSubsts(a.value)...)
			}
		case "[[", "test", "[":
			for k, a := range args {
				if !arithTestOp(a.value) {
					continue
				}
				if k > 0 {
					out = append(out, arithSubsts(args[k-1].value)...)
				}
				if k+1 < len(args) {
					out = append(out, arithSubsts(args[k+1].value)...)
				}
			}
		case "declare", "typeset", "local", "export", "readonly", "integer":
			integer := words[0].value == "integer"
			for _, a := range args {
				v := a.value
				if strings.HasPrefix(v, "-") && !strings.Contains(v, "=") {
					integer = integer || strings.Contains(v, "i")
					continue
				}
				if eq := strings.IndexByte(v, '='); integer && eq > 0 {
					out = append(out, arithSubsts(v[eq+1:])...)
				}
			}
		}
	}
	return out
}

// arithTestOp reports whether op compares its operands as numbers in
// [[ ]], test and [, where bash evaluates each operand as arithmetic.
func arithTestOp(op string) bool {
	switch op {
	case "-eq", "-ne", "-lt", "-le", "-gt", "-ge":
		return true
	}
	return false
}

// subscriptSubsts returns the substitutions in the subscript of each array
// name NAME[…] in the text of a word.
func subscriptSubsts(v string) []string {
	if !strings.Contains(v, "$(") && !strings.Contains(v, "`") {
		return nil
	}
	var out []string
	for i := 1; i < len(v); i++ {
		if v[i] != '[' || !isNameChar(v[i-1]) {
			continue
		}
		end := skipArithBracket(v, i)
		out = append(out, arithSubsts(v[i+1:end])...)
		i = end
	}
	return out
}
