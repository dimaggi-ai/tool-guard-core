package engine

import "strings"

// The text a program receives from a here-document is not the body as it
// is written. When the delimiter is not quoted (<<EOF, <<-EOF) the shell
// that reads the command line processes the body first (bash 5.3, checked
// with a real-shell oracle):
//
//   - a backslash-newline is removed, so `r\<newline>m` is `rm`, and the
//     closing line is matched on the joined line;
//   - with <<- the leading tabs of each joined line are removed;
//   - \$, \` and \\ become $, ` and \; any other backslash stays, and quotes
//     are plain characters;
//   - $VAR, ${...}, $(...), `...` and $((...)) are expanded.
//
// With a quoted delimiter (<<'EOF', <<"EOF", <<E\OF) the body is passed as
// written, apart from the tabs <<- removes.
//
// So `bash <<EOF` with the line `rm -rf \$HOME` runs `rm -rf $HOME`. Every
// check that reads a body as the program's text or data reads text(); every
// check that reads the commands the outer shell runs while it expands the
// body reads substs().

// text returns the text the program that reads the here-document
// receives. An expansion of the outer shell is left as written ($HOME,
// $(cmd)): its value is not known, so the text is read with it as an
// expansion, the way an unresolved word is read. A backslash that would
// quote the first character of such a value (\\$HOME) is dropped, so the
// expansion is not read as an escaped "$".
func (d hereDoc) text() string {
	if !d.expands {
		if !d.stripTabs {
			return d.body
		}
		lines := strings.SplitAfter(d.body, "\n")
		for i, l := range lines {
			lines[i] = strings.TrimLeft(l, "\t")
		}
		return strings.Join(lines, "")
	}
	text, _ := hereDocUnescape(hereDocJoin(d.body, d.stripTabs))
	return text
}

// outer reports whether the body is expanded by the outer shell and holds
// an expansion ($VAR, ${...}, $(...), `...`, $((...))). The program then
// receives the value, which the command line does not show: a shell that
// runs the body runs a command text built from an expansion, as with
// bash -c "$CMD".
func (d hereDoc) outer() bool {
	if !d.expands {
		return false
	}
	_, outer := hereDocUnescape(hereDocJoin(d.body, d.stripTabs))
	return outer
}

// substs returns the command substitutions the outer shell runs while it
// expands the body: none for a quoted delimiter. A substitution split over
// lines by a backslash-newline ($\<newline>(cmd)) runs too.
func (d hereDoc) substs() []string {
	if !d.expands {
		return nil
	}
	return extractHereDocSubsts(hereDocJoin(d.body, d.stripTabs))
}

// hereDocJoin returns the body of an expanding here-document with each
// backslash-newline removed and, for <<-, the leading tabs of each joined
// line removed. Other backslashes stay, so \$, \` and \\ still mark what
// the expansion leaves alone.
func hereDocJoin(body string, stripTabs bool) string {
	if !strings.Contains(body, "\\\n") && (!stripTabs || !strings.Contains(body, "\t")) {
		return body
	}
	var b strings.Builder
	lineStart := true // nothing of the joined line is written yet
	for i := 0; i < len(body); {
		c := body[i]
		switch {
		case c == '\\' && i+1 < len(body) && body[i+1] == '\n':
			i += 2
		case lineStart && stripTabs && c == '\t':
			i++
		case c == '\\' && i+1 < len(body):
			b.WriteString(body[i : i+2])
			lineStart = body[i+1] == '\n'
			i += 2
		default:
			b.WriteByte(c)
			lineStart = c == '\n'
			i++
		}
	}
	return b.String()
}

// hereDocUnescape applies the backslash rules of an expanding body to a
// joined body (hereDocJoin): \$ \` \\ lose their backslash. outer is true
// when an expansion of the outer shell remains.
func hereDocUnescape(joined string) (text string, outer bool) {
	if !strings.ContainsAny(joined, "\\$`") {
		return joined, false
	}
	var b strings.Builder
	for i := 0; i < len(joined); {
		c := joined[i]
		if c == '\\' && i+1 < len(joined) {
			switch next := joined[i+1]; {
			case next == '$' || next == '`':
				b.WriteByte(next)
				i += 2
				continue
			case next == '\\':
				if !hereDocExpansionAt(joined, i+2) {
					b.WriteByte('\\')
				}
				i += 2
				continue
			}
		}
		if hereDocExpansionAt(joined, i) {
			outer = true
		}
		b.WriteByte(c)
		i++
	}
	return b.String(), outer
}

// hereDocExpansionAt reports whether an unescaped expansion starts at s[i]
// of an expanding body: a backquote, or $ followed by a name, a digit, a
// special parameter, { or (.
func hereDocExpansionAt(s string, i int) bool {
	if i >= len(s) {
		return false
	}
	if s[i] == '`' {
		return true
	}
	if s[i] != '$' || i+1 >= len(s) {
		return false
	}
	c := s[i+1]
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		strings.IndexByte("{(@*#?$!-", c) >= 0
}

// hereDocContinues reports whether a line of an expanding body (without
// its newline) ends in a backslash that joins the next line to it: an odd
// number of backslashes at its end.
func hereDocContinues(line string) bool {
	n := 0
	for n < len(line) && line[len(line)-1-n] == '\\' {
		n++
	}
	return n%2 == 1
}
