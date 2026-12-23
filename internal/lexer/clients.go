package lexer

import (
	"slices"
	"strings"
)

// The command-line clients psql and mysql read a text before the server does.
// They take their own commands out of it, join what stands around them and cut
// the rest into statements. The functions in this file return the text that the
// server gets. They follow the simple commands only. For the others ok is false:
// the client can then send a statement that the text does not show.
//
// The rules follow psqlscan.l, psqlscanslash.l and mainloop.c in PostgreSQL 16
// and 18, and client/mysql.cc in MySQL 5.7 and 8.4 and in MariaDB 10.6 and 11.4.

const byteOrderMark = "\ufeff"

// sent collects the statements that a client sends.
type sent struct {
	text  []byte
	start int    // of the statement that is not complete yet
	first string // its first word in upper case, or its first symbol
	code  []byte // the statement without comments, and without spaces before it
}

// add adds an element to the statement.
func (b *sent) add(kind elemKind, text string) {
	b.text = append(b.text, text...)
	switch {
	case kind == elemSpace, kind == elemComment, kind == elemMarker:
		if len(b.code) > 0 {
			b.code = append(b.code, ' ')
		}
		return
	case b.first == "":
		b.first = upperASCII(text)
	}
	b.code = append(b.code, text...)
}

// send ends the statement with the semicolon in text.
func (b *sent) send(text string) {
	b.text = append(b.text, text...)
	b.start, b.first, b.code = len(b.text), "", b.code[:0]
}

// drop removes the statement.
func (b *sent) drop() {
	b.text, b.first, b.code = b.text[:b.start], "", b.code[:0]
}

func (b *sent) empty() bool { return b.start == len(b.text) }

// PsqlText returns the text that psql sends to the server for s, without the
// statements that the server rejects for an open quote or parenthesis.
//
// Outside quotes every backslash starts a client command, except in \; and \:.
// After a command that does not exist psql skips the rest of the line and keeps
// the statement. An escape in a string of MySQL often reads like that, as the \n
// in 'don\'t\n'. What other commands do depends on the version of psql, its
// settings and the server. The data after a COPY FROM STDIN comes out as SQL.
func PsqlText(s string) (text string, ok bool) {
	s = strings.TrimPrefix(s, byteOrderMark)
	// Version 15 and older ones take \v for a letter. psql replaces a variable by
	// its value, and an error message can hold any text of the query.
	ok = !strings.ContainsAny(s, "\x00\v") && !strings.Contains(s, ":LAST_ERROR_MESSAGE")
	sc := scanner{s: s, opts: &PostgresOptions}
	var b sent
	depth, rejected, escapes := 0, false, false
	end := func(semicolon string) {
		if depth > 0 || rejected {
			b.drop()
		} else {
			b.send(semicolon)
		}
		depth, rejected, escapes = 0, false, false
	}
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == ';' || s[i+1] == ':') {
			i++ // psql removes the backslash and does not send at this semicolon
			b.add(elemSymbol, s[i:i+1])
			if s[i] == ';' {
				if depth > 0 {
					rejected = rejected || b.first != "CREATE"
				} else {
					b.first = ""
				}
			}
			escapes = false
			i++
			continue
		}
		if s[i] == '\\' {
			name, args, next := psqlCommand(s, i)
			i = next
			switch {
			case !isPsqlCommand(name):
			case (name == "g" || name == "gx") && args == "",
				name == "watch" && !strings.ContainsAny(args, "'\"`\\:"):
				end(";")
			case (name == "r" || name == "reset") && !strings.ContainsAny(args, "\\`"):
				rejected = true
				end(";")
			case name == "t" && !strings.ContainsAny(args, "\\`"):
			case name[0] == 'd' && !strings.ContainsAny(args, "\\`") && !strings.HasPrefix(s[i:], `\`):
				// \dt and the like only print. When the name does not exist, psql
				// skips the rest of the line as well.
			default:
				ok = false
			}
			continue
		}
		// psql reads each line of 'a'\n'b' alone, and the server reads one string.
		// After E'a' the backslash is an escape in the second line, but not to psql.
		var el element
		var err error
		isEscape := (s[i] == 'E' || s[i] == 'e') && strings.HasPrefix(s[i+1:], "'")
		if isEscape {
			el, err = delimited(s, i+2, '\'', elemString, true, "escape string literal")
		} else {
			el, err = sc.next(i)
		}
		if err != nil {
			el.end = len(s)
			rejected = err != errUnclosedComment
		}
		text := s[i:el.end]
		if escapes && s[i] == '\'' && strings.Contains(text, `\'`) {
			ok = false
		}
		escapes = isEscape || escapes && (el.kind == elemSpace || el.kind == elemComment || s[i] == '\'')
		i = el.end
		switch text {
		case "(":
			depth++
		case ")":
			depth = max(depth-1, 0)
		case ";":
			if depth == 0 {
				end(";")
				continue
			}
			// Only CREATE RULE has a semicolon in parentheses.
			rejected = rejected || b.first != "CREATE"
		}
		b.add(el.kind, text)
	}
	end("")
	return string(b.text), ok
}

// psqlCommand returns the name of the client command at the backslash at i, its
// arguments and where the SQL goes on. The arguments include further commands on
// the line, except for one directly after the name.
func psqlCommand(s string, i int) (name, args string, next int) {
	i++
	end := strings.IndexAny(s[i:], "\\ \t\r\f\n")
	if end < 0 {
		return s[i:], "", len(s)
	}
	end += i
	name = s[i:end]
	if isPsqlCommand(name) && s[end] == '\\' && !strings.HasPrefix(s[end:], `\\`) {
		return name, "", end
	}
	next = lineEndAt(s, end)
	return name, strings.Trim(s[end:next], " \t\r\f"), next
}

// isPsqlCommand reports whether a version of psql can have the command. It knows
// the letters that follow a backslash in a string of MySQL, and \G. Only names
// that start with d or lo_ can hold other signs, as in [CORP\dave].
func isPsqlCommand(name string) bool {
	switch {
	case name == "":
		return false
	case name[0] == 'd', strings.HasPrefix(name, "lo_"):
		return true
	case strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_+!?") != "":
		return false
	case name[0] == 'b':
		return strings.HasPrefix(name, "bind")
	case name[0] == 'r':
		return name == "r" || name == "reset" || name == "restrict"
	case name[0] == 't':
		return name == "t" || name == "timing"
	}
	return !strings.ContainsRune("nNZ_G", rune(name[0]))
}

func lineEndAt(s string, i int) int {
	if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
		return i + n
	}
	return len(s)
}

// mysqlClient is one way in which a mysql client can read a text.
type mysqlClient struct {
	dollarQuotes bool // $a$ quotes a string (MySQL 8.4, when the server knows it)
	ansiQuotes   bool // "a\" is complete (MariaDB with ANSI_QUOTES)
	// dashes says where -- without a space after it starts a comment: nowhere,
	// before anything else of a statement (MariaDB), or also after the spaces and
	// comments before a statement (MariaDB when it removes comments).
	dashes int
}

// MySQLTexts returns the texts that the clients of MySQL and MariaDB send to the
// server for s, and s itself, which an application sends.
func MySQLTexts(s string) (texts []string, ok bool) {
	clients := []mysqlClient{{}}
	if strings.Contains(s, "$") {
		clients = append(clients, mysqlClient{dollarQuotes: true})
	}
	if strings.Contains(s, "--") || strings.Contains(s, `\"`) || strings.Contains(s, "/*M!") {
		clients = append(clients, mysqlClient{dashes: 1}, mysqlClient{dashes: 2})
	}
	if strings.Contains(s, `\"`) {
		clients = append(clients, mysqlClient{dashes: 1, ansiQuotes: true}, mysqlClient{dashes: 2, ansiQuotes: true})
	}
	texts, ok = []string{s}, true
	for _, client := range clients {
		text, certain := client.text(s)
		ok = ok && certain
		if !slices.Contains(texts, text) {
			texts = append(texts, text)
		}
	}
	return texts, ok
}

// text returns the text that the client sends for s. A backslash that the client
// leaves in the SQL is doubled, except in \N.
func (c mysqlClient) text(s string) (text string, ok bool) {
	b, ok := c.read(s)
	return string(b.text), ok && !isMySQLCommand(b.code) // MySQL 8.4 looks for one at the end, too
}

func (c mysqlClient) read(s string) (b sent, ok bool) {
	opts := MySQLOptions
	if c.ansiQuotes {
		opts = MySQLANSIOptions
	}
	opts.MySQLExecComments = false
	s = strings.TrimPrefix(s, byteOrderMark)
	sc := scanner{s: s, opts: &opts}
	ok = strings.IndexByte(s, 0) < 0
	conditional := false   // in /*! ... */
	opener, before := 0, 0 // where that starts, and the length of the code before it
	head, lineEnd := 0, -1 // up to head the line has only spaces and comments
	for i := 0; i < len(s); {
		rest := s[i:]
		if head == i && (len(b.code) == 0 || conditional) && !isSpace(rest[0]) {
			if lineEnd < i {
				lineEnd = lineEndAt(s, i)
			}
			line := s[i:lineEnd]
			if strings.HasPrefix(line, "/*") {
				ok = ok && !mysqlLosesComment(line)
			} else if command, certain := mysqlLineCommand(line); command {
				// MySQL 8.4 drops a version comment that stands before the command.
				ok = ok && certain && b.first == ""
				i = lineEnd
				continue
			}
		}
		switch {
		case rest[0] == '\\':
			ok = ok && !conditional
			if len(rest) == 1 || rest[1] == '\n' || strings.HasPrefix(rest[1:], "\r\n") {
				i++
				continue
			}
			i += 2
			switch rest[1] {
			case 'N':
				b.add(elemSymbol, `\N`)
			case 'g', 'G', 'q':
				b.send(";")
			case 'c':
				b.drop()
			case '#', '-', 'n', 'p', 'Q', 's', 't', 'w', 'W', 'x':
			case '?', 'h', 'r', 'R', 'u': // with arguments
				if rest[1] == 'r' {
					b.drop()
				}
				n := strings.IndexAny(rest, ";\n")
				if n < 0 {
					return b, ok
				}
				if i += n - 2; rest[n] == ';' {
					i++
				}
			case '!', '.', 'C', 'd', 'e', 'P', 'T':
				ok = false
			default:
				b.add(elemSymbol, `\\`)
			}

		case rest[0] == ';':
			ok = ok && !conditional && !isMySQLCommand(b.code)
			end := 1
			for end < len(rest) && isSpace(rest[end]) && rest[end] != '\n' {
				end++
			}
			b.send(rest[:end])
			i += end

		case isSpace(rest[0]):
			if b.empty() {
				b.send(rest[:1])
			} else {
				b.add(elemSpace, rest[:1])
			}
			if i++; head == i-1 || rest[0] == '\n' {
				head = i
			}

		case strings.HasPrefix(rest, "/*!"), strings.HasPrefix(rest, "/*M!") && c.dashes > 0:
			ok = ok && !conditional
			conditional, opener, before = true, i, len(b.code)
			n := mysqlExecCommentOpenerLen(rest, 0)
			b.add(elemMarker, rest[:n])
			i += n

		case strings.HasPrefix(rest, "/*"):
			comment, _, closed := strings.Cut(rest[2:], "*/")
			ok = ok && !conditional
			if strings.HasPrefix(comment, "+") {
				// At the end of the line the client forgets that this is a hint.
				_, lines, _ := strings.Cut(comment, "\n")
				ok = ok && !strings.Contains(comment, `\`) && !strings.ContainsAny(lines, ";'\"`#") && !strings.Contains(lines, "--")
			}
			if strings.Contains(comment, "/*!") || strings.Contains(comment, "/*+") || strings.Contains(comment, "/*M!") {
				ok = false
			}
			if !closed {
				b.text = append(b.text, rest...)
				return b, ok
			}
			b.add(elemComment, rest[:len(comment)+4])
			if i += len(comment) + 4; head == i-len(comment)-4 && !strings.Contains(comment, "\n") {
				head = i
			}

		case conditional && strings.HasPrefix(rest, "*/"):
			conditional, b.code = false, b.code[:min(before, len(b.code))]
			b.add(elemMarker, "*/")
			if i += 2; head == opener && !strings.Contains(s[opener:i], "\n") {
				head = i
			}

		case strings.HasPrefix(rest, "--") && (len(rest) == 2 || isSpace(rest[2])), rest[0] == '#':
			comment, empty := rest[:lineEndAt(rest, 0)], b.empty()
			b.add(elemComment, comment)
			if empty {
				b.start = len(b.text)
			}
			i += len(comment)

		case strings.HasPrefix(rest, "--") && (c.dashes == 1 && b.empty() || c.dashes == 2 && b.first == ""):
			i += lineEndAt(rest, 0)

		case strings.HasPrefix(rest, "--"):
			// The server takes -- before a control character for a comment. Without
			// its comments --/* */ 1 is one, too.
			ok = ok && !isMySQLCommentSpace(rest[2]) && !strings.HasPrefix(rest[2:], "/*")
			b.add(elemSymbol, "-")
			i++

		default:
			if rest[0] == '$' && c.dollarQuotes {
				if tag := mysqlDollarTag(rest); tag != "" {
					end := strings.Index(rest[len(tag):], tag)
					if end < 0 {
						b.text = append(b.text, '\'')
						return b, ok
					}
					end += 2 * len(tag)
					ok = ok && !strings.Contains(rest[:end], `\$`)
					b.add(elemString, "''")
					i += end
					continue
				}
			}
			el, err := sc.next(i)
			if err != nil {
				b.text = append(b.text, rest...)
				return b, ok
			}
			b.add(el.kind, s[i:el.end])
			i = el.end
		}
	}
	return b, ok
}

// isMySQLCommand reports whether the mysql client takes the statement for one of
// its commands, and not only for one without an effect on the text.
func isMySQLCommand(stmt []byte) bool {
	command, certain := mysqlLineCommand(string(stmt))
	return command && !certain
}

// mysqlLosesComment reports whether MySQL 8.4 takes the end of a line that opens a
// comment for the command go or ?. It skips the comments before a command, and in
// one without an end it stops two bytes too early.
func mysqlLosesComment(line string) bool {
	line = strings.TrimSuffix(line, "\r")
	end := lowerASCII(strings.TrimSpace(line[max(2, len(line)-2):]))
	return (end == "go" || end == "?") && !strings.Contains(line[2:], "*/")
}

// mysqlDollarTag returns the opening quote $tag$ at the start of s, or "".
func mysqlDollarTag(s string) string {
	end := 1
	for end < len(s) && (isAlpha(s[end]) || isDigit(s[end]) || s[end] == '_' || s[end] >= 0x80) {
		end++
	}
	if end == len(s) || s[end] != '$' {
		return ""
	}
	return s[:end+1]
}

// mysqlLineCommand reports whether the mysql client can take the line for one of
// its commands, such as "use db" or "source file". It does so only before a
// statement and for a line without a semicolon. certain reports that the command
// has no effect on the text after it.
func mysqlLineCommand(line string) (command, certain bool) {
	line = strings.TrimSpace(line)
	name, args := line, ""
	if n := strings.IndexAny(line, " \t"); n >= 0 {
		name, args = line[:n], strings.TrimSpace(line[n:])
	}
	name = lowerASCII(name)
	if name != "delimiter" && (strings.Contains(line, ";") || strings.Contains(line, `\g`)) {
		return false, false
	}
	switch name {
	case "clear", "ego", "exit", "go", "nopager", "notee", "nowarning", "print", "quit", "rehash", "status", "warnings":
		return args == "", true
	case "edit", "resetconnection", "sandbox", "costs":
		return args == "", false
	case "use":
		return true, !strings.ContainsAny(args, "'\"`\\#$") && !strings.Contains(args, "/*") && !strings.Contains(args, "--")
	case "?", "charset", "connect", "delimiter", "help", "pager", "prompt", "query_attributes", "source",
		"ssl_session_data_print", "system", "tee":
		return true, false
	}
	return false, false
}
