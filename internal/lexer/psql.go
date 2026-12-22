package lexer

import (
	"hash/maphash"
	"slices"
	"strings"
)

// psqlEnds lists the commands after which psql starts a new statement: it has
// sent the text before the command, or dropped it. After any other command, also
// an unknown one, the statement goes on.
var psqlEnds = map[string]bool{
	"g": true, "gx": true, "gset": true, "gexec": true, "gdesc": true,
	"watch": true, "crosstabview": true, "parse": true, "q": true, "quit": true,
	"r": true, "reset": true,
	"startpipeline": true, "sendpipeline": true, "syncpipeline": true, "endpipeline": true,
	"flush": true, "flushrequest": true, "getresults": true,
	"close": true, "close_prepared": true,
}

// psqlUnsure lists the commands whose effect PsqlStatements does not follow in
// every case. They exist in some versions of psql only, read the lines after
// them, or can turn a mode on, such as the pipeline mode, in which \g fails.
// After a failed command psql keeps the statement.
var psqlUnsure = map[string]bool{
	"parse":         true,
	"startpipeline": true, "sendpipeline": true, "syncpipeline": true, "endpipeline": true,
	"flush": true, "flushrequest": true, "getresults": true,
	"close": true, "close_prepared": true, "restrict": true,
	"set": true, "getenv": true, "prompt": true, "password": true, "c": true, "connect": true,
	"e": true, "edit": true, "ef": true, "ev": true,
	"i": true, "include": true, "ir": true, "include_relative": true,
}

// psqlLoads lists the commands that load a text: from an editor in place of the
// statement, or from a file, which can also be the rest of the input. The open
// statement is then replaced, or sent after that text.
var psqlLoads = map[string]bool{
	"e": true, "edit": true, "ef": true, "ev": true,
	"i": true, "include": true, "ir": true, "include_relative": true,
}

// psqlAsks holds the number of input lines that a command can read as answers.
var psqlAsks = map[string]int{"prompt": 1, "password": 2, "c": 1, "connect": 1}

// mysqlEscapes holds the characters that stand after a backslash in a string of
// MySQL and start no command of any psql version, so psql skips the line.
const mysqlEscapes = "'\"0nZ%_"

// psqlOpen is a statement that is not complete yet. It keeps the tokens in
// pieces, since a statement can go on in two ways after a client command.
type psqlOpen struct {
	before   *psqlOpen
	tokens   []Token
	insert   bool   // starts with INSERT
	rejected bool   // has a ` outside quotes, which no server with psql accepts
	complex  bool   // has a sign that PostgreSQL accepts in some places only
	assigns  bool   // ends with =
	escaped  bool   // has a string that ends with an escaped quote on another server
	cut      bool   // has a client command after such a string
	depth    int    // open parentheses
	content  uint64 // hash of the tokens
}

var psqlSeed = maphash.MakeSeed()

// add returns the statement with more tokens.
func (o *psqlOpen) add(tokens ...Token) *psqlOpen {
	if len(tokens) == 0 {
		return o
	}
	next := &psqlOpen{insert: tokens[0].IsKeyword("INSERT")}
	if o != nil {
		*next = *o
	}
	next.before, next.tokens = o, tokens
	for _, tok := range tokens {
		switch {
		case tok.Kind == TokLParen:
			next.depth++
		case tok.Kind == TokRParen:
			next.depth--
		}
		next.rejected = next.rejected || tok.isOther("`")
		next.complex = next.complex || tok.isOther("[") || tok.isOther("$")
		next.assigns = tok.isOther("=") || next.assigns && tok.Kind == TokCommand
		next.escaped = next.escaped || tok.escaped
		next.cut = next.cut || tok.Kind == TokCommand
		next.content = maphash.Comparable(psqlSeed, struct {
			before  uint64
			kind    TokenKind
			val     string
			escaped bool
		}{next.content, tok.Kind, tok.Val, tok.escaped})
	}
	return next
}

// all returns the tokens of the statement.
func (o *psqlOpen) all() []Token {
	var pieces [][]Token
	for ; o != nil; o = o.before {
		pieces = append(pieces, o.tokens)
	}
	slices.Reverse(pieces)
	return slices.Concat(pieces...)
}

// psqlKey tells the readings apart that have reached the same place.
type psqlKey struct {
	pos     int
	branch  *psqlIf
	kind    byte
	content uint64
}

// key returns the same key for two statements whose classes stay equal, whatever
// follows. That holds for equal tokens. An INSERT stays an INSERT with any
// values, so a dump of many rows needs one reading per line. Of two such
// statements the one with fewer open parentheses counts.
func (o *psqlOpen) key(pos int, branch *psqlIf) psqlKey {
	k := psqlKey{pos: pos, branch: branch}
	switch {
	case o == nil:
	case o.rejected:
		k.kind = 'r'
	case o.insert && !o.complex && o.assigns:
		k.kind = '='
	case o.insert && !o.complex:
		k.kind = 'i'
	default:
		k.kind, k.content = 'c', o.content
	}
	return k
}

// psqlIf is an open \if. saved is the statement at the start of the branch,
// to which psql returns when it skips the branch.
type psqlIf struct {
	before *psqlIf
	saved  *psqlOpen
}

// PsqlStatements returns the statements that psql can send to a server for s.
// Outside quotes every backslash except \; and \: starts a client command,
// which is not a part of the SQL.
//
// The arguments of a command end at the next backslash. After an error psql
// skips the rest of the line, and what is an error depends on its version, its
// settings and the server. In the same way psql runs or skips the text after
// \if. So the text goes on in both ways, and a statement can come out twice.
//
// A TokCommand in a statement stands for a client command after a string that
// ends elsewhere on another server. There the backslash is more likely an escape
// in a string, as in 'don\'t\n'.
//
// words is not nil when s has a command of psqlUnsure, or a string that psql and
// the server read in different ways, so that stmts can miss a statement. words[i]
// then reports whether one of them can read a word at s[i].
//
// ok is false when stmts and words can miss a statement: the text has too many
// readings to follow, or sets a mode in which psql reads the lines after it in
// another way.
func PsqlStatements(s string) (stmts [][]Token, words []bool, ok bool) {
	opts := PostgresOptions
	opts.stopAtCommand = true
	type state struct {
		pos    int
		open   *psqlOpen
		branch *psqlIf
	}
	seen := map[psqlKey]int{} // the lowest number of open parentheses
	var queue []state
	push := func(pos int, open *psqlOpen, branch *psqlIf) {
		k, depth := open.key(pos, branch), 0
		if open != nil && !open.rejected {
			depth = open.depth
		}
		if lowest, ok := seen[k]; !ok || depth < lowest {
			seen[k] = depth
			queue = append(queue, state{pos, open, branch})
		}
	}
	sent := map[uint64]bool{}
	lineFrom, lineEnd := 0, 0
	seenWords, unsure, split := make([]bool, len(s)), false, false
	work := 64*len(s) + 1<<24
	ok = true
	push(0, nil, nil)
	for len(queue) > 0 {
		st := queue[0]
		queue = queue[1:]
		work -= 64
		tokens, end, err := lexFrom(s, st.pos, opts)
		if err == nil || err == errClientCommand {
			work -= end - st.pos
		} else {
			work -= len(s) - st.pos // it has looked for the end of the quote
		}
		for _, tok := range tokens {
			if tok.Kind == TokIdent {
				seenWords[tok.pos] = true
			}
			split = split || tok.split
		}
		open := st.open
		if n := lastSemicolon(tokens); n >= 0 {
			all := append(open.all(), tokens[:n+1]...)
			work -= 8 * len(all)
			stmts = append(stmts, SplitStatements(all, false)...)
			open, tokens = nil, tokens[n+1:]
			start := 0
			for i, tok := range all {
				if tok.Kind != TokSemicolon {
					continue
				}
				if copiesInput(all[start:i]) {
					// The rest of the line belongs to the text after the data.
					eol := lineEndAt(s, tok.pos)
					rest, _, err := lexFrom(s[:eol], tok.pos, opts)
					work -= len(s) - tok.pos
					if err == nil {
						push(copyDataEnd(s, eol), (*psqlOpen)(nil).add(rest[lastSemicolon(rest)+1:]...), st.branch)
					} else {
						ok = false
					}
				}
				start = i + 1
			}
		}
		open = open.add(tokens...)
		send := func() {
			// The server rejects a statement with an open parenthesis.
			if open != nil && open.depth <= 0 && !sent[open.content] {
				sent[open.content] = true
				all := open.all()
				work -= 8 * len(all)
				stmts = append(stmts, all)
			}
			open = nil
		}
		if err != errClientCommand {
			if err == nil || err == errUnclosedComment {
				send() // at the end of the input
			}
			continue
		}
		if end < lineFrom || end >= lineEnd {
			lineFrom, lineEnd = end, lineEndAt(s, end)
		}
		name, argsEnd := psqlCommand(s[:lineEnd], end)
		work -= argsEnd - end
		if work < 0 {
			return stmts, seenWords, false
		}
		args := unquoteArgs.Replace(strings.TrimSuffix(s[end+1+len(name):argsEnd], `\\`))
		// \g (format=csv) sets options, and fails without the closing parenthesis.
		// The argument can also come from a variable, a shell command or an escape.
		unsure = unsure || psqlUnsure[name] ||
			(name == "g" || name == "gx") && args != "" && strings.IndexByte("(`:\\", args[0]) >= 0
		if open != nil && open.escaped && !open.cut && !(psqlEnds[name] && name[0] == 'g') {
			open = open.add(Token{Kind: TokCommand})
		}
		// The text goes on with the statement, or with the one from before a
		// branch that psql skips.
		skipped, branch := open, st.branch
		skippedBranch := branch
		next := []int{argsEnd, lineEnd}
		if name == "" || strings.IndexByte(mysqlEscapes, name[0]) >= 0 {
			next = next[1:]
		}
		switch {
		case psqlEnds[name]:
			if copiesInput(open.all()) {
				work -= len(s) - lineEnd
				next = append(next, copyDataEnd(s, lineEnd))
			}
			send()
			skipped = open
		case psqlLoads[name]:
			before := open
			send()
			skipped, open = open, before
		case name == "copy":
			work -= len(s) - lineEnd
			next = append(next, copyDataEnd(s, lineEnd))
		case psqlAsks[name] > 0:
			// psql reads the answer first, and then the rest of this line.
			if lineEnd < len(s) {
				if _, _, err := lexFrom(s[:lineEnd], argsEnd, opts); err != nil {
					ok = false
				}
			}
			for eol := lineEnd; eol < len(s) && len(next) < 2+psqlAsks[name]; {
				eol = lineEndAt(s, eol+1)
				next = append(next, eol)
			}
		case name == "if":
			branch = &psqlIf{before: branch, saved: open}
			skippedBranch = branch
		case (name == "elif" || name == "else") && branch != nil:
			skipped = branch.saved
			branch = &psqlIf{before: branch.before, saved: open}
		case name == "endif" && branch != nil:
			skipped = branch.saved
			branch = branch.before
			skippedBranch = branch
		}
		if (name == "set" || name == "getenv" || name == "prompt") && strings.Contains(args, "SINGLE") { // SINGLELINE and SINGLESTEP
			ok = false
		}
		for _, pos := range next {
			push(pos, open, branch)
			push(pos, skipped, skippedBranch)
		}
	}
	if split {
		tokens := LexOpen(s, PostgresOptions)
		for _, tok := range tokens {
			if tok.Kind == TokIdent {
				seenWords[tok.pos] = true
			}
		}
		stmts = append(stmts, SplitStatements(tokens, false)...)
	} else if !unsure {
		seenWords = nil
	}
	return stmts, seenWords, ok
}

// unquoteArgs removes the quotes and spaces from the arguments of a command.
var unquoteArgs = strings.NewReplacer("'", "", `"`, "", " ", "", "\t", "", "\r", "", "\f", "", "\v", "")

// copiesInput reports whether psql sends the lines after a statement as data.
func copiesInput(stmt []Token) bool {
	return len(stmt) > 0 && stmt[0].IsKeyword("COPY") &&
		slices.ContainsFunc(stmt, func(tok Token) bool { return tok.IsKeyword("STDIN") })
}

// copyDataEnd returns the end of the data for a COPY FROM STDIN whose line ends
// at eol: a line with only \. or the end of s.
func copyDataEnd(s string, eol int) int {
	for eol < len(s) {
		start := eol + 1
		eol = lineEndAt(s, start)
		if strings.TrimSuffix(s[start:eol], "\r") == `\.` {
			break
		}
	}
	return eol
}

func lineEndAt(s string, i int) int {
	if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
		return i + n
	}
	return len(s)
}

func lastSemicolon(tokens []Token) int {
	for i := len(tokens) - 1; i >= 0; i-- {
		if tokens[i].Kind == TokSemicolon {
			return i
		}
	}
	return -1
}

// psqlCommand returns the name of the client command at the backslash at i in a
// line that ends with s, and the end of its arguments, after a \\ that separates
// it from the next one.
func psqlCommand(s string, i int) (name string, argsEnd int) {
	end := i + 1
	for end < len(s) && s[end] != '\\' && !isSpace(s[end]) {
		end++
	}
	name = s[i+1 : end]
	if name == "" { // always an error
		return name, len(s)
	}
	for ; end < len(s); end++ {
		switch c := s[end]; c {
		case '\\':
			if strings.HasPrefix(s[end:], `\\`) {
				end += 2
			}
			return name, end
		case '\'', '"', '`':
			for end++; end < len(s) && s[end] != c; end++ {
				if c == '\'' && s[end] == '\\' {
					end++
				}
			}
		}
	}
	return name, len(s)
}
