package engine

import (
	"slices"
	"strings"
)

// This file implements a real, quote-aware POSIX-shell-like tokenizer that
// replaces the previous best-effort byte/whitespace scanner behind
// shellTouchesProtected (see protect.go). It exists because the old scanner
// used strings.Fields (no quote awareness), a one-pair unquote(), and a raw
// byte scan for redirect operators — so quoting, command substitution, and
// variable expansion all slipped through, and a literal separator inside a
// quoted string wrongly split a command in two. Those were documented as
// "accepted limits"; this is the promised replacement that makes shell-write
// coverage real rather than illusory.
//
// GRAMMAR (what tokenizeShell recognizes)
//
//	word          := run of the following, concatenated, with NO unquoted
//	                 whitespace or operator between them:
//	                   - bare characters
//	                   - '…'          single quotes: everything literal, no
//	                                  expansion of any kind (POSIX 2.2.2)
//	                   - "…"          double quotes: literal, EXCEPT \$ \` \" \\
//	                                  \<newline> are the only escapes and
//	                                  $… / `…` still introduce expansions
//	                                  (POSIX 2.2.3). No globbing.
//	                   - \c           backslash escape outside quotes: c is
//	                                  literal; \<newline> is a line continuation
//	                   - $VAR ${…} $(…) `…` $((…))  → expansions (see below)
//	separator     := one of  ;  ;;  &  &&  |  ||  |&  (  )  <newline>  <cr>
//	                 — ends the current command (a "segment").
//	redirection   := >  >>  >|  <>  &>  &>>          (writes a file operand)
//	              |  >&  <&                          (fd-dup: operand is an fd
//	                                                  number, or in bash a file)
//	              |  <  <<  <<-  <<<                 (reads; operand never written)
//	                 An optional leading UNQUOTED fd number (2>, 1>>) binds to
//	                 the operator, not to a word.
//
// Adjacent quoted and unquoted pieces are one word — `'/prot'ected/f`,
// `r”m`, and `"/protected/"f` each resolve to a single concatenated literal.
// This is the property the old one-pair unquote() lacked, and it is what
// closes the concatenated-quoting evasion.
//
// FAIL-CLOSED ON UNRESOLVED EXPANSION (the security-critical decision)
//
// Command substitution ($(…) / `…`) and variable expansion ($VAR / ${…}) are
// deliberately NOT evaluated. This is a deterministic, offline policy control:
// it does not — and must not — execute the substituted command, and it does
// not have the agent's real shell environment, so it cannot know what those
// forms expand to. A tokenizer that guessed (e.g. treated $VAR as the empty
// string, or as its literal text) would manufacture a false answer about a
// path it cannot actually see.
//
// The only correct behavior for a security control that cannot resolve a value
// is to refuse to certify it safe. So every word carries an `unresolved` flag
// set whenever it contained any substitution/expansion we could not evaluate.
//
// Two DISTINCT threats hide behind `unresolved`, and they need different
// handling — conflating them (an earlier version did) is a mistake:
//
//  1. The RESOLVED VALUE is used as a path. `$VAR`/`${VAR}` and the captured
//     OUTPUT of a substitution are side-effect-free as text: they only matter
//     when that text lands in a redirect target or a mutating-command argument.
//     shellTouchesProtected fails closed on an unresolved word in exactly those
//     positions (we can't prove it doesn't resolve under a protected prefix) and
//     nowhere else, so `echo $HOME` does not fire — the fail-closed is scoped to
//     the decisions that actually compare a path.
//  2. The substitution itself EXECUTES a command. `$(…)`/“ `…` “ run their
//     body for its side effects regardless of where the output goes, so
//     `echo $(rm /protected/f)` and `x=$(rm /protected/f)` really delete the
//     file even though the output is never used as a path. Position-scoping is
//     the WRONG test for this: extractCommandSubsts hands each inner command
//     back to shellTouchesProtected, which recurses into it. That is precise —
//     it fires only when the inner command genuinely writes — where a blanket
//     "any substitution anywhere is a hit" would block ubiquitous benign
//     `echo $(date)` / `for f in $(ls)`.
//
// This mirrors the reasoning already documented in path_classify.go
// (DenyOnResolveFailure / the Windows-normalization fix): when the control
// genuinely cannot see the resolved value, it fails toward denial, and the
// choice is documented rather than left implicit.
//
// DOCUMENTED LIMITS (considered, not missed)
//
// The residual limits below fall into two safe classes: OVER-approximations
// (may raise a spurious hit — annoying but never a bypass) and offline-
// unknowable expansions we do NOT fail closed on because doing so would block
// ubiquitous benign commands. For the latter, the robust control is unchanged:
// keep bash OUT of the write-capable policy scope (tg hook/-proxy -protect-paths
// runs regardless of policy).
//
//   - The tokenizer does not unwrap command WRAPPERS, expand a GLOB, or
//     resolve an UNRESOLVED argv[0]. Its callers in protect.go do: they strip
//     wrappers (shellWrapperProgs), match file name patterns against the
//     protected paths (globTouchesProtected), and fail closed on a program
//     name that is not a literal. The tokenizer leaves a TILDE literal;
//     matchLiteralPath places a leading tilde, alone or before a slash, under
//     the home directory of this process and fails closed on any other tilde
//     form.
//   - A # COMMENT is not stripped and a here-document BODY is not parsed
//     specially: the text is tokenized as ordinary commands. The name rule in
//     protect_mention.go denies a command that holds either one when its text
//     names a protected path.
//   - Arithmetic `$((…))` is flagged `unresolved` like any other `$(`-form. It
//     cannot yield a path, so the only effect is a possible conservative hit if
//     such a word is a mutating-command argument — the safe direction.
type shellTokenKind int

const (
	tokWord       shellTokenKind = iota // a shell word (command name, argument, or redirect operand)
	tokSep                              // a control operator that ends a command: ; ;; & && | || |& ( ) newline
	tokRedirWrite                       // output redirection whose operand is a file we may WRITE: > >> >| <> &> &>>
	tokRedirDup                         // fd-dup redirection >& <& : operand is an fd number (2>&1) or, in bash, a file
	tokRedirRead                        // input redirection < << <<- <<< : operand is read, never written
)

// shellToken is one lexical token. For a tokWord, `value` is the word with
// quotes/escapes resolved and unresolved expansions elided, `raw` is the exact
// source substring (kept for human-readable audit reasons), and `unresolved`
// records that the word contained substitution/expansion we could not evaluate.
// For operator tokens, `value` is the operator text and the other fields are
// unused.
type shellToken struct {
	kind       shellTokenKind
	value      string
	raw        string
	unresolved bool
	// marked is value with shellUnresolvedMark at each unresolved expansion.
	marked string
	// ifsUnknown: the word holds an unquoted expansion of IFS whose value
	// the guard cannot read, so the words bash runs are unknown.
	ifsUnknown bool
	// bare counts the unquoted expansions in the word that the tokenizer
	// left unresolved: bash splits their values into words. bareLead is
	// the NAME when the word starts with an unquoted $NAME or ${NAME}
	// followed by '/' ($HOME/bin/tool).
	bare     int
	bareLead string
	// fd is the file descriptor number written before a redirection
	// operator (the "2" of 2<FILE), or "".
	fd string
}

// tokenizeShell lexes a raw shell command string into a flat token stream.
// It performs a single left-to-right pass with no lookahead beyond the current
// operator, and never executes or resolves anything — expansions are detected
// and skipped, not evaluated (see the file header for why). Malformed input
// (an unterminated quote or substitution) is consumed to end-of-string rather
// than rejected: this is a detector, so degrading to "one long literal word"
// is safe (it can only over-match), whereas erroring out would let a
// deliberately-malformed command dodge the check entirely.
// shellUnresolvedMark stands in the marked text of a word for each expansion
// the tokenizer could not evaluate. A NUL byte cannot be part of a real
// command argument.
const shellUnresolvedMark = 0

func tokenizeShell(cmd string) []shellToken { return tokenizeShellMode(cmd, false) }

// tokenizeShellZsh is tokenizeShell that also reads the write operators of
// zsh and fish (>!, >>!, &>!, &>>! and >?) as writes, and a
// backslash-newline as nothing. The protected-path checks use it: there
// the word after such an operator may be a file the call writes. The
// policy classifiers use tokenizeShell, the bash reading, where the word
// after >? stays an argument of the command.
func tokenizeShellZsh(cmd string) []shellToken { return tokenizeShellMode(cmd, true) }

// commentStart reports whether the "#" at i opens a comment. It must be the first
// byte of the command or follow a space, a tab or a newline: bash keeps every other
// byte inside a word, so the words "a\r#", "a(#" and "a>?#" hold an ordinary "#".
func commentStart(cmd string, i int) bool {
	if i == 0 {
		return true
	}
	switch cmd[i-1] {
	case ' ', '\t', '\n':
		return true
	}
	return false
}

// lexShell lexes cmd with IFS holding ifs (shell_ifs.go).
func lexShell(cmd string, zsh bool, ifs ifsState) []shellToken {
	var toks []shellToken

	var wb strings.Builder // resolved literal of the in-progress word
	wordStart := -1        // source index where the in-progress word began
	unresolved := false    // in-progress word contained an unresolved expansion
	started := false       // a word has begun (may still be empty, e.g. "")
	ifsUnknown := false    // in-progress word holds a split the guard cannot read
	bare := 0              // unquoted expansions left unresolved in the word
	bareLead := ""         // NAME of a leading unquoted $NAME/ or ${NAME}/

	// Where a word is not split (shell_ifs.go): the command position is
	// tracked across words, assignments and reserved words.
	cmdStart := true  // the next word may be an assignment or the program
	declCmd := false  // the program is a declaration builtin (export, local)
	operand := false  // the next word is the operand of a redirection
	caseWord := false // the next word is the word of case
	dbracket := false // inside [[ ... ]]
	wsBreak := false  // a split at IFS white space ended the last field

	begin := func(pos int) {
		if !started {
			wordStart = pos
			started = true
		}
	}
	// word appends the in-progress word, ending at end in cmd.
	word := func(end int) {
		marked := wb.String()
		value := strings.ReplaceAll(marked, string(rune(shellUnresolvedMark)), "")
		raw := ""
		if wordStart >= 0 && wordStart <= end {
			raw = cmd[wordStart:end]
		}
		toks = append(toks, shellToken{
			kind:  tokWord,
			value: value,
			raw:   raw,
			// A mark that came in with the input also makes the word
			// unresolved: that is how the argument of sh -c carries the
			// expansions of the outer command into the inner check.
			unresolved: unresolved || len(value) != len(marked),
			marked:     marked,
			ifsUnknown: ifsUnknown,
			bare:       bare,
			bareLead:   bareLead,
		})
		switch {
		case operand:
			operand = false
		case caseWord:
			caseWord = false
		case dbracket:
			if raw == "]]" {
				dbracket = false
			}
		case cmdStart:
			switch {
			case shellAssignRe.MatchString(raw):
			case ifsReservedWords[raw]:
			case raw == "case":
				caseWord = true
			case raw == "[[":
				dbracket = true
				cmdStart = false
			default:
				cmdStart = false
				declCmd = ifsDeclBuiltins[value]
			}
		}
	}
	reset := func() {
		wb.Reset()
		wordStart = -1
		unresolved = false
		started = false
		ifsUnknown = false
		bare = 0
		bareLead = ""
	}
	flush := func(end int) {
		if started {
			word(end)
		}
		reset()
		wsBreak = false
	}
	// splits reports whether an unquoted expansion at i is split into
	// fields (shell_ifs.go).
	splits := func(i int) bool {
		if operand || caseWord || dbracket {
			return false
		}
		if started && (cmdStart || declCmd) && shellAssignRe.MatchString(cmd[wordStart:i]) {
			return false
		}
		return true
	}
	// split emits the value of an unquoted IFS expansion that spans
	// cmd[i:end], breaking the word at the characters of IFS.
	split := func(i, end int, val string) {
		chars := ifs.splitChars()
		for k := 0; k < len(val); k++ {
			c := val[k]
			switch {
			case !strings.ContainsRune(chars, rune(c)):
				begin(i)
				wb.WriteByte(c)
				wsBreak = false
			case ifsIsSpace(c):
				if started {
					word(i)
					reset()
					wsBreak = true
				}
			case started:
				word(i)
				reset()
				wsBreak = false
			case wsBreak:
				// IFS white space next to another IFS character makes
				// one break.
				wsBreak = false
			default:
				// An IFS character with no field before it ends an
				// empty field.
				begin(i)
				word(end)
				reset()
			}
		}
	}

	i := 0
	n := len(cmd)
	for i < n {
		c := cmd[i]

		// Unquoted whitespace ends a word but is not itself a token.
		if c == ' ' || c == '\t' {
			flush(i)
			i++
			continue
		}

		// A "#" begins a comment that runs to the end of the line, but only after
		// real blanks. bash and zsh ignore a comment, so its text is not an
		// argument, and reading it as one both blocks commands whose comment
		// merely mentions a protected path and lets a "'" after the "#" open a
		// quote that swallows the next line.
		//
		// The gate is narrower than bash. This tokenizer ends a word at a carriage
		// return, at "(" and ")", and at the redirection operators, where bash
		// keeps the byte inside the word. So "echo a<CRLF>#", "echo @(#)" and
		// "echo a>?#" are single words whose "#" is ordinary and whose write after
		// it is real; skipping from that "#" hides the write. Only a line start and
		// blanks are accepted, which can only cost an over-read, never a bypass.
		if c == '#' && commentStart(cmd, i) {
			for i < n && cmd[i] != '\n' {
				i++
			}
			continue
		}

		// zsh process substitution =(list) runs the list and passes the name
		// of a temporary file that holds its output, as <(list) passes a
		// pipe. It is read as <( so that every checker sees the list as a
		// command whose output the program reads: sh =(curl URL) runs the
		// download. It exists only at the start of a word ("x=(a b)" is an
		// array assignment) and not as "=((", and bash rejects it as a syntax
		// error, so the bash reading loses nothing.
		if c == '=' && !started && i+1 < n && cmd[i+1] == '(' && (i+2 >= n || cmd[i+2] != '(') {
			toks = append(toks, shellToken{kind: tokRedirRead, value: "<"})
			i++
			continue
		}

		// Control / redirection operators. Recognized before quotes because
		// outside a quote these characters are always operators, never word
		// content.
		if kind, text, opLen := matchShellOperator(cmd, i, zsh); opLen > 0 {
			// An unquoted, unexpanded, all-digits word immediately preceding a
			// redirection is a file-descriptor number (2>, 1>>) that binds to
			// the operator, not a standalone argument. `raw == value` proves no
			// quoting/escaping/expansion happened.
			fd := ""
			if isRedirKind(kind) && started && wb.Len() > 0 &&
				cmd[wordStart:i] == wb.String() && isAllDigits(wb.String()) {
				fd = wb.String()
				reset()
			} else {
				flush(i)
			}
			toks = append(toks, shellToken{kind: kind, value: text, fd: fd})
			if kind == tokSep {
				cmdStart, declCmd, operand, caseWord = true, false, false, false
			} else {
				operand = true
			}
			i += opLen
			continue
		}

		switch c {
		case '\'':
			// Single quotes: everything literal until the next single quote.
			begin(i)
			i++
			for i < n && cmd[i] != '\'' {
				wb.WriteByte(cmd[i])
				i++
			}
			if i < n {
				i++ // consume closing quote
			}
			continue

		case '"':
			// Double quotes: literal except the POSIX escapes \$ \` \" \\
			// \<newline>, and $…/`…` still introduce (unresolved) expansions.
			begin(i)
			i++
			for i < n && cmd[i] != '"' {
				switch {
				case cmd[i] == '\\' && i+1 < n && isDquoteEscape(cmd[i+1]):
					if cmd[i+1] != '\n' { // \<newline> is a line continuation: drop both
						wb.WriteByte(cmd[i+1])
					}
					i += 2
				case cmd[i] == '$':
					newi, isExp, lit := consumeDollar(cmd, i)
					if lit {
						wb.WriteByte('$')
					} else if isExp {
						unresolved = true
						wb.WriteByte(shellUnresolvedMark)
					}
					i = newi
				case cmd[i] == '`':
					unresolved = true
					wb.WriteByte(shellUnresolvedMark)
					i = skipBacktick(cmd, i)
				default:
					wb.WriteByte(cmd[i])
					i++
				}
			}
			if i < n {
				i++ // consume closing quote
			}
			continue

		case '`':
			// Backtick command substitution outside quotes: unresolved.
			if splits(i) {
				bare++
			}
			begin(i)
			unresolved = true
			wb.WriteByte(shellUnresolvedMark)
			i = skipBacktick(cmd, i)
			continue

		case '$':
			// An unquoted expansion of IFS is split into words.
			if end, val, isIFS, ok := ifsExpansionAt(cmd, i, ifs); isIFS && splits(i) {
				if ok {
					split(i, end, val)
				} else {
					begin(i)
					unresolved, ifsUnknown = true, true
					bare++
					wb.WriteByte(shellUnresolvedMark)
				}
				i = end
				continue
			}
			begin(i)
			// bash ANSI-C ($'…') and locale ($"…") quoting are NOT decoded:
			// mark the word unresolved and skip the quoted region raw. Without
			// this, a hex/octal-encoded path — rm $'\x2fprotected\x2ff' — would
			// tokenize to a harmless literal and slip past. This form only
			// exists OUTSIDE double quotes (inside "…" the following quote is
			// either literal or the closing delimiter), which is why it lives
			// here in the unquoted branch and not in consumeDollar.
			if i+1 < n && cmd[i+1] == '\'' {
				unresolved = true
				wb.WriteByte(shellUnresolvedMark)
				i = skipDollarSingleQuote(cmd, i+1)
				continue
			}
			if i+1 < n && cmd[i+1] == '"' {
				unresolved = true
				wb.WriteByte(shellUnresolvedMark)
				i = skipDoubleQuoteRaw(cmd, i+1)
				continue
			}
			newi, isExp, lit := consumeDollar(cmd, i)
			if lit {
				wb.WriteByte('$')
			} else if isExp {
				unresolved = true
				wb.WriteByte(shellUnresolvedMark)
				// $((…)) is a number, which IFS does not split.
				if splits(i) && !strings.HasPrefix(cmd[i:], "$((") {
					bare++
					if wordStart == i && newi < n && cmd[newi] == '/' {
						bareLead = plainParamName(cmd[i:newi])
					}
				}
			}
			i = newi
			continue

		case '\\':
			// Backslash escape outside quotes: next character is literal;
			// backslash-newline is a line continuation (both dropped), and
			// it does not start a word: bash removes it before it splits
			// the text into words.
			if zsh && i+1 < n && cmd[i+1] == '\n' {
				i += 2
				continue
			}
			begin(i)
			if i+1 < n {
				if cmd[i+1] == '\n' {
					i += 2
					continue
				}
				wb.WriteByte(cmd[i+1])
				i += 2
				continue
			}
			i++ // trailing backslash: drop
			continue

		default:
			begin(i)
			wb.WriteByte(c)
			i++
		}
	}
	flush(n)
	return toks
}

// matchShellOperator reports the operator token starting at s[i], or opLen==0
// when s[i] does not begin an operator. It uses longest-match so multi-byte
// operators (&&, >>, <<-, <<<, &>>) win over their prefixes. Only the operator
// shapes that matter for segmentation and redirect-target extraction are
// distinguished; anything else that starts with one of these characters (there
// is nothing else in POSIX) is covered by the single-character fallbacks.
//
// zsh adds the write operators of zsh and fish (tokenizeShellZsh).
func matchShellOperator(s string, i int, zsh bool) (kind shellTokenKind, text string, opLen int) {
	c := s[i]
	next := func(off int) byte {
		if i+off < len(s) {
			return s[i+off]
		}
		return 0
	}
	switch c {
	case '\n', '\r':
		return tokSep, string(c), 1
	case ';':
		if next(1) == ';' {
			return tokSep, ";;", 2
		}
		return tokSep, ";", 1
	case '&':
		if next(1) == '&' {
			return tokSep, "&&", 2
		}
		if next(1) == '>' {
			if next(2) == '>' {
				if zsh && next(3) == '!' {
					return tokRedirWrite, "&>>!", 4 // zsh
				}
				return tokRedirWrite, "&>>", 3
			}
			if zsh && next(2) == '!' {
				return tokRedirWrite, "&>!", 3 // zsh
			}
			return tokRedirWrite, "&>", 2
		}
		return tokSep, "&", 1
	case '|':
		if next(1) == '|' {
			return tokSep, "||", 2
		}
		if next(1) == '&' {
			return tokSep, "|&", 2
		}
		return tokSep, "|", 1
	case '(':
		return tokSep, "(", 1
	case ')':
		return tokSep, ")", 1
	case '>':
		switch next(1) {
		case '>':
			if zsh && next(2) == '!' {
				return tokRedirWrite, ">>!", 3 // zsh
			}
			return tokRedirWrite, ">>", 2
		case '|':
			return tokRedirWrite, ">|", 2
		case '&':
			return tokRedirDup, ">&", 2
		case '!', '?':
			// zsh >! writes over a file like >|; fish >? writes a file
			// that does not exist yet. Read both as a write.
			if zsh {
				return tokRedirWrite, s[i : i+2], 2
			}
		}
		return tokRedirWrite, ">", 1
	case '<':
		switch next(1) {
		case '<':
			if next(2) == '<' {
				return tokRedirRead, "<<<", 3
			}
			if next(2) == '-' {
				return tokRedirRead, "<<-", 3
			}
			return tokRedirRead, "<<", 2
		case '&':
			return tokRedirDup, "<&", 2
		case '>':
			return tokRedirWrite, "<>", 2
		}
		return tokRedirRead, "<", 1
	}
	return tokWord, "", 0
}

// consumeDollar handles a '$' at s[i] (in a context where expansions apply,
// i.e. anywhere except inside single quotes). It advances past the expansion
// and reports whether an actual expansion was present (isExpansion) or the '$'
// is a literal dollar (literalDollar) that the caller should emit verbatim.
// It does not evaluate anything — see the file header for the rationale.
func consumeDollar(s string, i int) (next int, isExpansion bool, literalDollar bool) {
	if i+1 >= len(s) {
		return i + 1, false, true // lone trailing '$'
	}
	switch c := s[i+1]; {
	case c == '(':
		return skipCommandSubst(s, i+1), true, false // $(…) and $((…))
	case c == '{':
		return skipParamExpansion(s, i+1), true, false // ${…}
	case isNameStart(c):
		j := i + 2
		for j < len(s) && isNameChar(s[j]) {
			j++
		}
		return j, true, false // $VAR
	case isSpecialParam(c):
		return i + 2, true, false // $@ $* $# $? $! $- $$ $0..$9
	case isZshParamFlag(c):
		// zsh: $=v splits, $~v globs, $^v distributes the value; flags may
		// stack ($=~v). Bash reads these literally, zsh expands them, so the
		// word is an expansion in at least one reading.
		j := i + 1
		for j < len(s) && isZshParamFlag(s[j]) {
			j++
		}
		switch {
		case j >= len(s):
		case s[j] == '{':
			return skipParamExpansion(s, j), true, false
		case isNameStart(s[j]):
			k := j + 1
			for k < len(s) && isNameChar(s[k]) {
				k++
			}
			return k, true, false
		case isSpecialParam(s[j]) && s[j] != '-':
			return j + 1, true, false
		}
		return i + 1, false, true
	default:
		return i + 1, false, true // '$' before a non-expansion char → literal
	}
}

// skipCommandSubst skips a $(…) command substitution (also $((…)) arithmetic)
// starting at the opening '(' at s[i]. It counts parentheses but honors nested
// quotes and backticks so a ')' that lives inside a quoted string — e.g.
// $(echo ")") — does not close the substitution early. Returns the index just
// past the matching ')', or len(s) if unterminated.
//
// A comment and the body of a here-document are skipped as bash reads them:
// a quote or a ')' in `# it's` or in a body line does not count.
func skipCommandSubst(s string, i int) int {
	depth := 0
	arith := i+1 < len(s) && s[i+1] == '(' // << is a shift there
	var due []hereDocDue
	for i < len(s) {
		if next, ok := skipShellQuote(s, i); ok {
			i = next
			continue
		}
		switch s[i] {
		case '#':
			if shellCommentAt(s, i) {
				for i < len(s) && s[i] != '\n' {
					i++
				}
				continue
			}
		case '<':
			if !arith && strings.HasPrefix(s[i:], "<<<") {
				i += 3
				continue
			}
			if !arith && strings.HasPrefix(s[i:], "<<") {
				if d, next, ok := readHereDocOp(s, i); ok {
					due = append(due, d)
					i = next
					continue
				}
			}
		case '\n':
			if len(due) > 0 {
				i++
				for _, d := range due {
					_, i = hereDocBodyAt(s, i, d)
				}
				due = nil
				continue
			}
		case '"':
			i = skipDoubleQuoteRaw(s, i)
			continue
		case '`':
			i = skipBacktick(s, i)
			continue
		case '\\':
			i += 2
			continue
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
		i++
	}
	return i
}

// skipParamExpansion skips a ${…} parameter expansion starting at the opening
// '{' at s[i]. Like skipCommandSubst it counts braces while honoring nested
// quotes (a '}' inside a quoted default value does not close early). Returns
// the index just past the matching '}', or len(s) if unterminated.
func skipParamExpansion(s string, i int) int {
	depth := 0
	for i < len(s) {
		if next, ok := skipShellQuote(s, i); ok {
			i = next
			continue
		}
		switch s[i] {
		case '"':
			i = skipDoubleQuoteRaw(s, i)
			continue
		case '`':
			i = skipBacktick(s, i)
			continue
		case '\\':
			i += 2
			continue
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
		i++
	}
	return i
}

// skipShellQuoteEnd advances past a POSIX single-quoted ('...') or bash ANSI-C
// single-quoted ($'...') region starting at s[i] (when outside double quotes).
// It reports ok=true when s[i] begins either quote form, next as the index just
// past the closing quote (or len(s) when unterminated), and closed=true iff a
// matching closing quote was found.
func skipShellQuoteEnd(s string, i int) (next int, closed bool, ok bool) {
	if i >= len(s) {
		return i, false, false
	}
	if s[i] == '$' && i+1 < len(s) && s[i+1] == '\'' {
		j := i + 2
		for j < len(s) {
			if s[j] == '\\' && j+1 < len(s) {
				j += 2
				continue
			}
			if s[j] == '\'' {
				return j + 1, true, true
			}
			j++
		}
		return len(s), false, true
	}
	if s[i] == '\'' {
		j := i + 1
		for j < len(s) && s[j] != '\'' {
			j++
		}
		if j < len(s) {
			return j + 1, true, true
		}
		return len(s), false, true
	}
	return i, false, false
}

// skipShellQuote advances past a single-quoted ('...') or ANSI-C ($'...')
// region starting at s[i]. Returns (next, true) if s[i] begins either form, or
// (i, false) otherwise. All shell quote scanners in pkg/engine should call this
// helper (or skipShellQuoteEnd) rather than ad-hoc skipSingleQuoteRaw or manual
// '\” loops so bash ANSI-C escapes like $'\” never desync quote tracking.
func skipShellQuote(s string, i int) (int, bool) {
	next, _, ok := skipShellQuoteEnd(s, i)
	return next, ok
}

// skipSingleQuoteRaw returns the index just past the single-quoted region that
// begins at s[i]=='\”. No escapes exist inside single quotes.
func skipSingleQuoteRaw(s string, i int) int {
	next, _, _ := skipShellQuoteEnd(s, i)
	return next
}

// skipDollarSingleQuote returns the index just past a bash ANSI-C $'…' region
// whose opening quote is at s[i]=='\”. Unlike a POSIX single-quoted string,
// ANSI-C quoting honors backslash escapes, so `\'` is an escaped quote that does
// NOT terminate the region — `$'\”` is the one-character string "'". Using the
// POSIX skipSingleQuoteRaw here (which treats `\` as literal and stops at the
// first `'`) ended the region one quote early and let the tokenizer re-open a
// stray single-quote that swallowed a following real redirect; this
// escape-aware skip fixes that. We still evaluate nothing — the word stays
// unresolved — we only need to consume the correct span.
func skipDollarSingleQuote(s string, i int) int {
	i++
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) {
			i += 2
			continue
		}
		if s[i] == '\'' {
			return i + 1
		}
		i++
	}
	return i
}

// skipDoubleQuoteRaw returns the index just past the double-quoted region that
// begins at s[i]=='"'. Backslash escapes the next byte so an escaped '"' does
// not close the region.
func skipDoubleQuoteRaw(s string, i int) int {
	i++
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) {
			i += 2
			continue
		}
		if s[i] == '"' {
			return i + 1
		}
		i++
	}
	return i
}

// skipBacktick returns the index just past the backtick-substitution region
// that begins at s[i]=='`'. Backslash escapes the next byte.
func skipBacktick(s string, i int) int {
	i++
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) {
			i += 2
			continue
		}
		if s[i] == '`' {
			return i + 1
		}
		i++
	}
	return i
}

// isDquoteEscape reports whether, inside double quotes, a backslash before c is
// an escape. POSIX 2.2.3: only $ ` " \ and <newline> are escapable; before any
// other character the backslash is literal.
func isDquoteEscape(c byte) bool {
	switch c {
	case '$', '`', '"', '\\', '\n':
		return true
	}
	return false
}

func isNameStart(c byte) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

// isZshParamFlag reports whether c is a zsh flag that may stand between '$'
// and a parameter: '=' splits the value, '~' reads it as a pattern, '^'
// distributes it over the word.
func isZshParamFlag(c byte) bool {
	return c == '=' || c == '~' || c == '^'
}

func isNameChar(c byte) bool {
	return isNameStart(c) || (c >= '0' && c <= '9')
}

// isSpecialParam reports whether c is a POSIX special parameter that forms a
// one-character expansion after '$' ($@ $* $# $? $! $- $$ and $0..$9).
func isSpecialParam(c byte) bool {
	switch c {
	case '@', '*', '#', '?', '!', '-', '$':
		return true
	}
	return c >= '0' && c <= '9'
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// isBareFd reports whether a redirect-dup operand is a plain file descriptor
// (a number, or '-' meaning "close") rather than a filename. `2>&1` and `>&-`
// dup/close descriptors and write no file; `>&out.log` (bash) names a file.
func isBareFd(s string) bool {
	return s == "-" || isAllDigits(s)
}

func isRedirKind(k shellTokenKind) bool {
	return k == tokRedirWrite || k == tokRedirDup || k == tokRedirRead
}

// extractCommandSubsts returns the inner command text of every top-level
// command substitution — $(…) and `…` — that would actually EXECUTE when cmd
// runs. This is the one place where "unresolved" is not enough: unlike variable
// expansion, a command substitution RUNS a command for its side effects
// regardless of where its captured output lands, so `echo $(rm /protected/f)`
// and `x=$(rm /protected/f)` really delete the file even though the output is
// never used as a path. The caller (shellTouchesProtected) recurses into each
// returned body so the inner write is caught precisely — and ONLY when the inner
// command truly writes, so benign `echo $(date)` / `x=$(cat f)` do not fire.
//
// Substitutions inside SINGLE quotes are literal (not executed) and skipped;
// inside double quotes they ARE active and collected. A substitution in
// arithmetic text ($((…)), ((…)), $[…], a subscript, let and the numeric
// tests) runs even when quoted and is collected (shell_arith.go). A
// substitution inside a ${…} parameter expansion is collected (the funsub
// form `${ …;}` is out of scope, noted in the file header's limits).
// Nested substitutions are reached by the caller's recursion on each body.
//
// A comment is skipped. The body of a here-document is read on its own: in
// an expanding body (unquoted delimiter) quotes are plain characters, so the
// substitution in `it's $(rm f)` runs and is collected; a body with a quoted
// delimiter is read as shell text, as before.
func extractCommandSubsts(cmd string) []string {
	out := extractSubsts(cmd, false)
	for _, b := range arithWordSubsts(cmd) {
		if !slices.Contains(out, b) {
			out = append(out, b)
		}
	}
	return out
}

// extractHereDocSubsts is extractCommandSubsts for the body of an expanding
// here-document, where quotes and # are plain characters.
func extractHereDocSubsts(body string) []string {
	return extractSubsts(body, true)
}

func extractSubsts(cmd string, body bool) []string {
	var out []string
	i, n := 0, len(cmd)
	inDQuote := false
	var due []hereDocDue
	for i < n {
		c := cmd[i]
		shell := !body && !inDQuote
		if shell {
			if next, ok := skipShellQuote(cmd, i); ok {
				i = next
				continue
			}
		}
		switch {
		case c == '\\':
			i += 2 // escaped byte (over-skipping a literal '\' is harmless here)
		case !body && c == '"':
			inDQuote = !inDQuote
			i++
		case shell && c == '#' && shellCommentAt(cmd, i):
			for i < n && cmd[i] != '\n' {
				i++
			}
		case shell && strings.HasPrefix(cmd[i:], "<<<"):
			i += 3
		case shell && strings.HasPrefix(cmd[i:], "<<"):
			d, next, ok := readHereDocOp(cmd, i)
			if !ok {
				i += 2
				break
			}
			due = append(due, d)
			i = next
		case shell && c == '\n' && len(due) > 0:
			i++
			for _, d := range due {
				end, next := hereDocBodyAt(cmd, i, d)
				body := cmd[i:end]
				if d.expands {
					body = hereDocJoin(body, d.stripTabs)
				}
				out = append(out, extractSubsts(body, d.expands)...)
				i = next
			}
			due = nil
		case c == '`':
			end := skipBacktick(cmd, i)
			if end-1 > i+1 {
				out = append(out, cmd[i+1:end-1])
			}
			i = end
		case c == '$' && i+1 < n && cmd[i+1] == '(' && !(i+2 < n && cmd[i+2] == '('):
			end := skipCommandSubst(cmd, i+1) // index past the matching ')'
			if end-1 > i+2 {
				out = append(out, cmd[i+2:end-1])
			}
			i = end
		case c == '$' && i+1 < n && cmd[i+1] == '(':
			// $(( … )) is arithmetic when it closes with "))"; bash reads
			// $((cmd); x) and $((cmd) ) as a command substitution that
			// starts with a subshell.
			end, arith := arithGroup(cmd, i+1)
			if arith {
				out = append(out, arithSubsts(cmd[i+3:end-2])...)
			} else if end-1 > i+2 {
				out = append(out, cmd[i+2:end-1])
			}
			i = end
		case c == '$' && i+1 < n && cmd[i+1] == '[':
			// $[ … ]: the old arithmetic form of bash and zsh.
			end := skipArithBracket(cmd, i+1)
			out = append(out, arithSubsts(cmd[i+2:end])...)
			i = end + 1
		case c == '$' && i+1 < n && cmd[i+1] == '{':
			// A substitution in the word of ${x:-$(cmd)} runs, and so
			// does one in a subscript or an offset, quoted or not
			// (${a['$(cmd)']}, ${s:'a[$(cmd)]'}): bash expands that text
			// again as arithmetic. The text is read as arithmetic text.
			end := skipParamExpansion(cmd, i+1)
			if end-1 > i+2 {
				out = append(out, arithSubsts(cmd[i+2:end-1])...)
			}
			i = end
		case shell && c == '(' && i+1 < n && cmd[i+1] == '(' && (i == 0 || strings.IndexByte(" \t\n;&|(", cmd[i-1]) >= 0):
			// (( … )) and for (( … )): an arithmetic command, when the
			// text closes with "))"; otherwise nested subshells, read on.
			if end, arith := arithGroup(cmd, i); arith {
				out = append(out, arithSubsts(cmd[i+2:end-2])...)
				i = end
				break
			}
			i++
		case shell && c == '(' && i > 0 && zshQualGlued(cmd[i-1]):
			// A zsh glob qualifier list: *(e:CODE:) and *(+NAME) run code
			// (shell_zsh_qual.go). The group itself is read on, so a
			// substitution inside it is still collected.
			if !(i+1 < n && cmd[i+1] == '(') {
				out = append(out, zshQualifierCode(cmd, i, skipCommandSubst(cmd, i))...)
			}
			i++
		default:
			i++
		}
	}
	return out
}

// shellIncomplete reports whether bash cannot parse cmd as a whole command:
// a quote, a backtick, $( or ${ that does not close, a pipe or && / || with
// no command on one side, or a redirection with no operand. The readers
// read such text as far as it goes (tokenizeShell), so a caller that must
// not guess checks this. cmd has its here-document bodies split off, and
// toks are its tokens (tokenizeShell).
func shellIncomplete(cmd string, toks []shellToken) bool {
	return shellUnclosed(cmd) || shellDanglingOp(toks)
}

// shellUnclosed reports a quote, a backtick, $( or ${ in cmd that does not
// close.
func shellUnclosed(text string) bool {
	// The skip helpers return the length of the text when a region does
	// not close. A NUL byte after the text, which no command holds, tells
	// that apart from a region that closes on the last byte.
	cmd := text + "\x00"
	n := len(text)
	i := 0
	inDQuote := false
	for i < n {
		if !inDQuote {
			if end, closed, ok := skipShellQuoteEnd(text, i); ok {
				if !closed {
					return true
				}
				i = end
				continue
			}
		}
		c := cmd[i]
		switch {
		case c == '\\':
			i += 2
		case c == '"':
			inDQuote = !inDQuote
			i++
		case !inDQuote && c == '#' && shellCommentAt(cmd, i):
			for i < n && cmd[i] != '\n' {
				i++
			}
		case c == '`':
			end := skipBacktick(cmd, i)
			if end > n {
				return true
			}
			i = end
		case c == '$' && i+1 < n && cmd[i+1] == '(':
			end := skipCommandSubst(cmd, i+1)
			if end > n {
				return true
			}
			i = end
		case c == '$' && i+1 < n && cmd[i+1] == '{':
			end := skipParamExpansion(cmd, i+1)
			if end > n {
				return true
			}
			i = end
		default:
			i++
		}
	}
	return inDQuote
}

// shellDanglingOp reports a pipe, |&, && or || with no command before or
// after it, and a redirection operator with no operand word. A newline
// after the operator continues the command. The tokenizer reads a process
// substitution, <(list) or >(list), as a redirection followed by "(": it
// is an operand, of itself or of a redirection before it.
func shellDanglingOp(toks []shellToken) bool {
	joins := func(t shellToken) bool {
		return t.kind == tokSep && (t.value == "|" || t.value == "|&" || t.value == "&&" || t.value == "||")
	}
	// procSubstAt: toks[k] and toks[k+1] are a process substitution, the
	// operand of itself or of the redirection before it (cmd < <(list)).
	procSubstAt := func(k int) bool {
		return k+1 < len(toks) && (toks[k].kind == tokRedirRead || toks[k].kind == tokRedirWrite) &&
			(toks[k].value == "<" || toks[k].value == ">") && toks[k+1].kind == tokSep && toks[k+1].value == "("
	}
	for k, t := range toks {
		switch {
		case joins(t):
			if k == 0 || toks[k-1].kind == tokSep && toks[k-1].value != ")" {
				return true
			}
			j := k + 1
			for j < len(toks) && toks[j].kind == tokSep && (toks[j].value == "\n" || toks[j].value == "\r") {
				j++
			}
			if j == len(toks) || toks[j].kind == tokSep && toks[j].value != "(" {
				return true
			}
		case t.kind != tokWord && t.kind != tokSep:
			if !(procSubstAt(k) || procSubstAt(k+1) || k+1 < len(toks) && toks[k+1].kind == tokWord) {
				return true
			}
		}
	}
	return false
}

// hereDocDue is a here-document whose body starts on the next line.
type hereDocDue struct {
	delim     string
	stripTabs bool // <<-
	expands   bool // the delimiter is not quoted
}

// shellCommentAt reports whether the '#' at s[i] starts a comment: it
// begins a word.
func shellCommentAt(s string, i int) bool {
	return i == 0 || strings.IndexByte(" \t\n;&|()", s[i-1]) >= 0
}

// readHereDocOp reads the operator << or <<- at s[i] and its delimiter word.
// Quotes and backslashes in the word are removed, and any of them makes the
// body literal. ok is false when no word follows.
func readHereDocOp(s string, i int) (d hereDocDue, next int, ok bool) {
	k := i + 2
	if k < len(s) && s[k] == '-' {
		d.stripTabs = true
		k++
	}
	for k < len(s) && (s[k] == ' ' || s[k] == '\t') {
		k++
	}
	var b strings.Builder
	quoted := false
	for k < len(s) && strings.IndexByte(" \t\n;&|<>()", s[k]) < 0 {
		switch c := s[k]; c {
		case '\'', '"':
			quoted = true
			end := strings.IndexByte(s[k+1:], c)
			if end < 0 {
				return d, i + 2, false
			}
			b.WriteString(s[k+1 : k+1+end])
			k += end + 2
		case '\\':
			quoted = true
			if k+1 < len(s) {
				b.WriteByte(s[k+1])
			}
			k += 2
		default:
			b.WriteByte(c)
			k++
		}
	}
	if b.Len() == 0 && !quoted {
		return d, i + 2, false
	}
	d.delim, d.expands = b.String(), !quoted
	return d, k, true
}

// hereDocBodyAt finds the body of d that starts at s[i]: end is where the
// body ends and next is past its closing line. A body with no closing line
// runs to the end of s, as bash reads it. In an expanding body a
// backslash-newline joins the next line, and the closing line is matched
// on the joined line (hereDocContinues).
func hereDocBodyAt(s string, i int, d hereDocDue) (end, next int) {
	for start := i; start < len(s); {
		stop := strings.IndexByte(s[start:], '\n')
		line, after := s[start:], len(s)
		if stop >= 0 {
			line, after = s[start:start+stop], start+stop+1
		}
		for d.expands && stop >= 0 && hereDocContinues(line) && after < len(s) {
			stop = strings.IndexByte(s[after:], '\n')
			more, nextAfter := s[after:], len(s)
			if stop >= 0 {
				more, nextAfter = s[after:after+stop], after+stop+1
			}
			line, after = line[:len(line)-1]+more, nextAfter
		}
		if d.stripTabs {
			line = strings.TrimLeft(line, "\t")
		}
		if line == d.delim {
			return start, after
		}
		start = after
	}
	return len(s), len(s)
}
