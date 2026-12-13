package engine

import (
	"strings"
	"unicode/utf8"
)

// fishToPOSIX rewrites the text of a fish command (fish -c TEXT, fish -C
// TEXT) as a POSIX shell text that the tokenizer reads to the same words and
// commands. The checks read every shell text with the POSIX tokenizer, and
// fish differs from it in ways that move where a word or a command ends
// (fish 4.9):
//
//   - In single quotes \' is a quote and \\ a backslash: 'a\'b' is a'b.
//   - Outside quotes \xHH, \XHH, \ooo, \uXXXX, \UXXXXXXXX, \cX and \a \b \e
//     \f \n \r \t \v name a character, and every other \C is C.
//   - In double quotes only \" \$ \\ and backslash-newline are escapes, and
//     a backtick and "(" are ordinary characters.
//   - (CMD) is a command substitution anywhere outside quotes, also inside a
//     word (PRO(echo T)/m); $(CMD) is one outside and inside double quotes.
//     A backtick is an ordinary character.
//   - $NAME[INDEX] takes elements of a list: the index is not text.
//   - >| and N>| pipe the output of a command into the next one, as &| does.
//   - and, or and not before a command only join commands.
//   - A block ends with "end", not with "}", "fi" or "done": begin ... end,
//     if ... else if ... else ... end, while ... end, for ... end,
//     function NAME ... end and switch ... end. A block is one command of
//     a pipeline (begin; env; end | nc h 80 pipes env into nc), so each is
//     written as the POSIX compound command that reads the same way
//     (fishBlock).
//   - case PATTERN... holds patterns, not a command.
//
// Each word keeps its meaning: an escaped or quoted character stays quoted,
// an expansion stays an expansion, so a path that the fish text builds is
// the path the POSIX reading sees. The expansion marks that an outer reading
// left in the text are kept.
func fishToPOSIX(s string) string {
	out, _ := fishTranslate(s, 0, 0)
	return out
}

// fishKeywordsDropped are the fish words that, before a command, only join
// commands: the command after them runs.
var fishKeywordsDropped = map[string]bool{"and": true, "or": true, "not": true, "!": true}

// fishKeywordsLead are the words after which a command follows: the word
// after them is in command position too (time rm …).
var fishKeywordsLead = map[string]bool{"else": true, "time": true}

// fishBlock is an open fish block. end closes it with close. head is what
// the end of the block's first line adds: "then" after the condition of if,
// "do" after the condition of while or the list of for, "name" and "args"
// while the line of function NAME [OPTIONS] is read.
type fishBlock struct {
	close, head string
}

// fishOpenBlock reads the keyword w at command position. It writes the
// POSIX text that opens the block and returns the block, the next
// command-position flag and true; or false when w opens no block.
func fishOpenBlock(w string, b *strings.Builder) (fishBlock, bool, bool) {
	switch w {
	case "begin":
		b.WriteString("{ ")
		return fishBlock{close: "}"}, true, true
	case "if":
		b.WriteString("if ")
		return fishBlock{close: "fi", head: "then"}, true, true
	case "while":
		b.WriteString("while ")
		return fishBlock{close: "done", head: "do"}, true, true
	case "for":
		b.WriteString("for ")
		return fishBlock{close: "done", head: "do"}, false, true
	case "function":
		// function NAME OPTIONS; BODY; end is written as
		// function NAME { : OPTIONS; BODY; }: the options stay words.
		b.WriteString("function ")
		return fishBlock{close: "}", head: "name"}, false, true
	case "switch":
		// The value and the case patterns are words of ":" commands, and
		// every case body is read as a command of the group.
		b.WriteString("{ : ")
		return fishBlock{close: "}"}, false, true
	}
	return fishBlock{}, false, false
}

// fishEndHead writes what ends the first line of block k: "; then",
// "; do" or the "{" of a function body.
func fishEndHead(k *fishBlock, b *strings.Builder) {
	switch k.head {
	case "then", "do":
		b.WriteString("; " + k.head + " ")
	case "name":
		b.WriteString(" { :; ")
	case "args":
		b.WriteString("; ")
	}
	k.head = ""
}

// fishTranslate translates s from i. With stop set it stops after the
// unquoted stop byte that closes the text: ")" for a command substitution,
// "]" for the index of a variable. It returns the index after the text.
func fishTranslate(s string, i int, stop byte) (string, int) {
	var b strings.Builder
	n := len(s)
	cmdPos := stop != ']' // the next word is a command name
	inWord := false
	// opened: the text written last opens a list of commands ("{ ",
	// "then ", "do ", "else "). fish reads a ";" or newline there as an
	// empty command (begin; env; end); POSIX reads "{ ;" as an error, so
	// the separator is dropped.
	opened := false
	var blocks []fishBlock
	// closeAll closes the blocks a text leaves open. fish runs no part of
	// such a text, but its commands are still read.
	closeAll := func() {
		for k := len(blocks) - 1; k >= 0; k-- {
			if blocks[k].head != "" {
				fishEndHead(&blocks[k], &b)
				opened = true
			}
			if opened {
				b.WriteString(":")
				opened = false
			}
			b.WriteString("; " + blocks[k].close)
		}
		blocks = nil
	}
	for i < n {
		c := s[i]
		if stop != 0 && c == stop {
			closeAll()
			return b.String(), i + 1
		}
		wasOpened := opened
		if strings.IndexByte(" \t\n;", c) < 0 {
			opened = false
		}
		if !inWord && cmdPos {
			// A keyword that only joins commands: drop it. fish knows a
			// keyword also when it is quoted or escaped ('not', n\ot).
			if w, end := fishKeywordWord(s, i); w != "" {
				if fishKeywordsDropped[w] {
					i = end
					continue
				}
				if k, pos, ok := fishOpenBlock(w, &b); ok {
					blocks = append(blocks, k)
					i, cmdPos, opened = end, pos, w == "begin"
					continue
				}
				top := len(blocks) - 1
				if w == "end" && top >= 0 {
					if wasOpened {
						b.WriteString(":; ") // an empty block: begin; end
					}
					b.WriteString(blocks[top].close + " ")
					blocks = blocks[:top]
					i, cmdPos = end, false
					continue
				}
				if w == "else" && top >= 0 && blocks[top].close == "fi" {
					if wasOpened {
						b.WriteString(":; ") // an empty branch: if C; else
					}
					// else if COND is elif COND; then.
					if w2, end2 := fishKeywordWord(s, end); w2 == "if" {
						b.WriteString("elif ")
						blocks[top].head = "then"
						i = end2
						continue
					}
				}
				if w == "case" {
					// The patterns of case are not a command: ":" keeps
					// them words, and a substitution in them still runs.
					b.WriteString(": ")
					i = end
					cmdPos = false
					continue
				}
				if fishKeywordsLead[w] {
					b.WriteString(w + " ")
					i, opened = end, true
					continue
				}
			}
		}
		switch c {
		case ' ', '\t':
			if top := len(blocks) - 1; inWord && top >= 0 && blocks[top].head == "name" {
				// The function name ends: its options are words of ":".
				b.WriteString(" { : ")
				blocks[top].head = "args"
			} else {
				b.WriteByte(c)
			}
			inWord = false
			i++
			continue
		case '\n', ';':
			if top := len(blocks) - 1; top >= 0 && blocks[top].head != "" {
				fishEndHead(&blocks[top], &b)
				opened = true
			} else if opened {
				// An empty command after "{ ", "then " and the like.
			} else {
				b.WriteByte(c)
			}
			inWord, cmdPos = false, true
			i++
			continue
		case '#':
			// No comment starts inside an index: $x[#](cmd)] runs cmd.
			// The "#" is written escaped, so the POSIX reading of
			// $(: INDEX) does not take it for a comment either.
			if stop == ']' {
				b.WriteString(`\#`)
				i++
				inWord, cmdPos = true, false
				continue
			}
			if !inWord {
				for i < n && s[i] != '\n' {
					i++
				}
				continue
			}
		case '|':
			if strings.HasPrefix(s[i:], "||") {
				b.WriteString("||")
				i += 2
			} else {
				b.WriteByte('|')
				i++
			}
			inWord, cmdPos = false, true
			continue
		case '&':
			switch {
			case strings.HasPrefix(s[i:], "&&"):
				b.WriteString("&&")
				i += 2
			case strings.HasPrefix(s[i:], "&|"):
				b.WriteString(" | ")
				i += 2
			case strings.HasPrefix(s[i:], "&>"):
				b.WriteByte('&')
				i++
				inWord = false
				continue
			default:
				b.WriteByte('&')
				i++
			}
			inWord, cmdPos = false, true
			continue
		case '>':
			if strings.HasPrefix(s[i:], ">|") {
				// >| and N>| are pipes in fish: N is read as one more word
				// of the command, which only adds an argument.
				b.WriteString(" | ")
				i += 2
				inWord, cmdPos = false, true
				continue
			}
			if strings.HasPrefix(s[i:], ">&") {
				b.WriteString(">&")
				i += 2
			} else {
				b.WriteByte('>')
				i++
				if strings.HasPrefix(s[i:], "?") {
					i++ // >? and >>? write a file that does not exist yet
				}
			}
			inWord, cmdPos = false, false
			continue
		case '<':
			if strings.HasPrefix(s[i:], "<&") {
				b.WriteString("<&")
				i += 2
			} else {
				b.WriteByte('<')
				i++
			}
			inWord, cmdPos = false, false
			continue
		case ')', ']':
			if c == ']' {
				break
			}
			b.WriteString(`\)`)
			i++
			inWord, cmdPos = true, false
			continue
		}
		inWord, cmdPos = true, false
		switch c {
		case '\'':
			var lit strings.Builder
			i++
			for i < n && s[i] != '\'' {
				if s[i] == '\\' && i+1 < n && (s[i+1] == '\'' || s[i+1] == '\\') {
					i++
				}
				lit.WriteByte(s[i])
				i++
			}
			if i < n {
				i++
			}
			writePOSIXSingle(&b, lit.String())
		case '"':
			i = fishDoubleQuoted(s, i+1, &b)
		case '`':
			b.WriteString("\\`")
			i++
		case '$':
			i = fishDollar(s, i, &b, false)
		case '(':
			inner, next := fishTranslate(s, i+1, ')')
			b.WriteString("$(" + inner + ")")
			i = next
		case '\\':
			i = fishEscape(s, i, &b)
		default:
			b.WriteByte(c)
			i++
		}
	}
	closeAll()
	return b.String(), n
}

// fishKeywordWord returns the word at i when, with its quotes and escapes
// removed, it is made of letters or "!" only and ends at a blank, a ";", a
// newline, an operator (| & < > or the ")" of a substitution: fish
// ends a word there, begin; …; end|nc) or the end of the text; and the index after it and the blanks
// after it. An escape that names another character (\n, \x41) is not a
// letter.
func fishKeywordWord(s string, i int) (string, int) {
	var w strings.Builder
	j := i
	letter := func(c byte) bool { return c >= 'a' && c <= 'z' || c == '!' }
	for j < len(s) && strings.IndexByte(" \t\n;|&<>)", s[j]) < 0 {
		switch c := s[j]; {
		case letter(c):
			w.WriteByte(c)
			j++
		case c == '\'' || c == '"':
			k := j + 1
			for k < len(s) && s[k] != c && letter(s[k]) {
				w.WriteByte(s[k])
				k++
			}
			if k >= len(s) || s[k] != c {
				return "", i
			}
			j = k + 1
		case c == '\\' && j+1 < len(s) && s[j+1] == '\n':
			j += 2
		case c == '\\' && j+1 < len(s) && letter(s[j+1]) &&
			strings.IndexByte("abefnrtvxuc", s[j+1]) < 0:
			w.WriteByte(s[j+1])
			j += 2
		default:
			return "", i
		}
	}
	if w.Len() == 0 {
		return "", i
	}
	for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
		j++
	}
	return w.String(), j
}

// fishDoubleQuoted translates the inside of a fish double-quoted string from
// i (after the opening quote) and returns the index after the closing quote.
func fishDoubleQuoted(s string, i int, b *strings.Builder) int {
	n := len(s)
	b.WriteByte('"')
	for i < n && s[i] != '"' {
		c := s[i]
		switch {
		case c == '\\' && i+1 < n && s[i+1] == '\n':
			i += 2
		case c == '\\' && i+1 < n && strings.IndexByte(`"$\`, s[i+1]) >= 0:
			b.WriteByte('\\')
			b.WriteByte(s[i+1])
			i += 2
		case c == '\\':
			b.WriteString(`\\`)
			i++
		case c == '$':
			i = fishDollar(s, i, b, true)
		case c == '`':
			b.WriteString("\\`")
			i++
		default:
			b.WriteByte(c)
			i++
		}
	}
	b.WriteByte('"')
	if i < n {
		i++
	}
	return i
}

// fishDollar translates the expansion at the "$" at i: $(CMD) stays a
// command substitution, and $NAME, $$NAME and $NAME[INDEX] become ${NAME}.
// A "$" before anything else is an ordinary character here.
func fishDollar(s string, i int, b *strings.Builder, inDQ bool) int {
	n := len(s)
	if i+1 < n && s[i+1] == '(' {
		inner, next := fishTranslate(s, i+2, ')')
		b.WriteString("$(" + inner + ")")
		return next
	}
	j := i
	for j < n && s[j] == '$' {
		j++
	}
	k := j
	for k < n && isNameChar(s[k]) {
		k++
	}
	if k == j {
		b.WriteString(`\$`)
		return i + 1
	}
	b.WriteString("${" + s[j:k] + "}")
	// An index, or several of them: $x[1], $x[1..2], $x[$i], $x[(cmd)].
	// The index is not text of the word, but a substitution in it runs:
	// it is kept as $(: INDEX).
	for k < n && s[k] == '[' {
		var idx string
		if inDQ {
			idx, k = fishQuotedIndex(s, k+1)
		} else {
			idx, k = fishTranslate(s, k+1, ']')
		}
		if strings.TrimSpace(idx) != "" {
			b.WriteString("$(: " + idx + ")")
		}
	}
	return k
}

// fishQuotedIndex reads the index of a variable inside double quotes from
// i, up to the "]" that ends it or the quote that ends the string, and
// returns its expansions and the index after it.
func fishQuotedIndex(s string, i int) (string, int) {
	var b strings.Builder
	for i < len(s) && s[i] != '"' {
		switch s[i] {
		case ']':
			return b.String(), i + 1
		case '$':
			i = fishDollar(s, i, &b, true)
			b.WriteByte(' ')
		default:
			i++
		}
	}
	return b.String(), i
}

// fishEscape translates the escape at the backslash at i outside quotes and
// returns the index after it. The character it names is written quoted.
func fishEscape(s string, i int, b *strings.Builder) int {
	n := len(s)
	if i+1 >= n {
		return n
	}
	c := s[i+1]
	j := i + 2
	num := func(base, max int) (int, int) {
		v, k := 0, j
		for k < n && k-j < max {
			d := digitVal(s[k])
			if d < 0 || d >= base {
				break
			}
			v = v*base + d
			k++
		}
		return v, k
	}
	switch {
	case c == '\n':
		return j
	case c == 'x' || c == 'X':
		v, k := num(16, 2)
		if k == j {
			b.WriteByte(c)
			return j
		}
		writePOSIXByte(b, byte(v))
		return k
	case c >= '0' && c <= '7':
		j = i + 1
		v, k := num(8, 3)
		writePOSIXByte(b, byte(v))
		return k
	case c == 'u' || c == 'U':
		max := 4
		if c == 'U' {
			max = 8
		}
		v, k := num(16, max)
		if k == j || v > utf8.MaxRune {
			b.WriteByte(c)
			return j
		}
		writePOSIXSingle(b, string(rune(v)))
		return k
	case c == 'c' && j < n:
		writePOSIXByte(b, s[j]&0x1f)
		return j + 1
	}
	if ctl, ok := fishControlEscapes[c]; ok {
		writePOSIXByte(b, ctl)
		return j
	}
	writePOSIXByte(b, c)
	return j
}

// fishControlEscapes are the letters of the fish escapes that name a
// control character.
var fishControlEscapes = map[byte]byte{
	'a': '\a', 'b': '\b', 'e': 0x1b, 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t', 'v': '\v',
}

// writePOSIXByte writes one literal byte quoted. A NUL byte, which fish
// cannot pass in a word, is written as an unresolved expansion mark.
func writePOSIXByte(b *strings.Builder, c byte) {
	if c == 0 {
		b.WriteByte(shellUnresolvedMark)
		return
	}
	writePOSIXSingle(b, string([]byte{c}))
}

// writePOSIXSingle writes literal text in POSIX single quotes.
func writePOSIXSingle(b *strings.Builder, lit string) {
	b.WriteByte('\'')
	b.WriteString(strings.ReplaceAll(lit, `'`, `'\''`))
	b.WriteByte('\'')
}
