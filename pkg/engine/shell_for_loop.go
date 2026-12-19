package engine

import (
	"strings"
)

// forLoopRe matches a command that is one for loop and nothing else:
//
//	for f in *.go; do cp "$f" /tmp/bak/; done
//
// Group 1 is the loop name, group 2 the word list, group 3 the body.
var forLoopRe = lazyRegexp(`^\s*for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+([^;\n]*?)\s*[;\n]\s*do\s+([\s\S]*?)\s*[;\n]?\s*done\s*$`)

// forLoopListWord is a loop word the reading accepts: a file name or a glob
// with no quote, expansion, tilde or brace.
var forLoopListWord = lazyRegexp(`^[A-Za-z0-9_./*?+@%:,=\[\]!^-]+$`)

// forLoopBodyStop are words that end the reading when the loop body holds
// them: another loop or compound command, which can make the loop name hold
// a value the list does not show, and a change of directory, which changes
// where a relative glob of the list points.
var forLoopBodyStop = map[string]bool{
	"for": true, "do": true, "done": true, "while": true, "until": true,
	"select": true, "case": true, "esac": true, "function": true,
	"cd": true, "pushd": true, "popd": true,
}

// forLoopEscapes reports whether the body holds a backslash that changes
// how the reading below sees it: one before a quote, a dollar sign, a
// backquote, another backslash or a line end, or at the end. A backslash
// before another byte leaves the quotes and the uses of the loop name as
// they are; on Windows it is the separator of a path in double quotes
// ("C:\x\out/$f").
func forLoopEscapes(body string) bool {
	for i := 0; i < len(body); i++ {
		if body[i] == '\\' && (i+1 == len(body) || strings.IndexByte("\"'$`\\\n", body[i+1]) >= 0) {
			return true
		}
	}
	return false
}

// maxForLoopWords is the longest word list the reading accepts.
const maxForLoopWords = 16

// forLoopReadings reads a command that is one for loop whose body uses the
// loop name only as $NAME, alone or in a double-quoted string:
//
//	for f in *.go; do cp "$f" /tmp/bak/; done
//
// The loop name holds one word of the list in each pass: a file name the
// glob matches, or the word itself. The protected-path check cannot read
// "$f" and denies it; here every use is replaced by the word, as an
// unquoted glob, once per word of the list. The text then reads
// cp *.go /tmp/bak/, which the check reads like any other command. A use in
// double quotes keeps the glob live: "/x/$f" reads as "/x/"*.go.
//
// ok is false, and the command must be checked as written, unless the
// command is the loop and nothing else; every list word is a plain file name
// or glob (forLoopListWord); the body holds none of the texts freeNameReadings
// refuses, no brace, no IFS, no word of forLoopBodyStop, and the loop name
// in no other form (f=x, ${f}, '$f', a plain word f).
func forLoopReadings(cmd string) (texts []string, ok bool) {
	m := forLoopRe.FindStringSubmatchIndex(cmd)
	if m == nil {
		return nil, false
	}
	name := cmd[m[2]:m[3]]
	list := strings.Fields(cmd[m[4]:m[5]])
	bodyStart, bodyEnd := m[6], m[7]
	body := cmd[bodyStart:bodyEnd]
	if len(list) == 0 || len(list) > maxForLoopWords {
		return nil, false
	}
	for _, w := range list {
		if !forLoopListWord.MatchString(w) {
			return nil, false
		}
	}
	if strings.ContainsAny(body, "`#{}") || strings.Contains(body, "IFS") || forLoopEscapes(body) {
		return nil, false
	}
	for _, bad := range []string{"$(", "$'", "<<", "<(", ">("} {
		if strings.Contains(body, bad) {
			return nil, false
		}
	}
	if assignRunsText.MatchString(body) || freeNameSetsText.MatchString(body) || freeNamePrintV.MatchString(body) {
		return nil, false
	}
	plain, plainOK := freeNamePlainWords(body)
	if !plainOK {
		return nil, false
	}
	for _, w := range plain {
		if forLoopBodyStop[w] || freeNameSetterWords[w] || assignRunsWords[w] {
			return nil, false
		}
	}

	// Find the uses of the loop name in the body. Any other appearance of
	// the name ends the reading.
	type use struct {
		start, end int  // in cmd
		inQuotes   bool // inside a double-quoted string
		whole      bool // the quoted string is the use alone: "$f"
	}
	var uses []use
	single, double := false, false
	for i := bodyStart; i < bodyEnd; i++ {
		c := cmd[i]
		switch {
		case c == '\'' && !double:
			single = !single
			continue
		case c == '"' && !single:
			double = !double
			continue
		}
		if !isNameStart(c) || (i > bodyStart && isNameChar(cmd[i-1])) {
			continue
		}
		j := i
		for j < bodyEnd && isNameChar(cmd[j]) {
			j++
		}
		if cmd[i:j] != name {
			i = j - 1
			continue
		}
		if single || i == bodyStart || cmd[i-1] != '$' {
			return nil, false
		}
		start, end := i-1, j
		if j < bodyEnd && (cmd[j] == '[' || cmd[j] == ':') {
			return nil, false
		}
		u := use{start: start, end: end, inQuotes: double}
		if double && cmd[start-1] == '"' && end < bodyEnd && cmd[end] == '"' {
			u.start, u.end, u.whole = start-1, end+1, true
		}
		uses = append(uses, u)
		i = j - 1
	}
	if single || double || len(uses) == 0 {
		return nil, false
	}

	for _, w := range list {
		var b strings.Builder
		last := 0
		for _, u := range uses {
			b.WriteString(cmd[last:u.start])
			switch {
			case u.whole || !u.inQuotes:
				b.WriteString(w)
			default:
				// Close the quoted string around the word so a glob
				// in it stays a glob.
				b.WriteString(`"` + w + `"`)
			}
			last = u.end
		}
		b.WriteString(cmd[last:])
		texts = append(texts, b.String())
	}
	return texts, true
}
