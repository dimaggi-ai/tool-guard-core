package engine

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Inline interpreter code: python -c, perl -e, ruby -e, node -e and -p, bun
// -e, deno eval and php -r. The code is a program, and the commands it
// starts are commands the shell would otherwise show. Each language has a
// reader that finds the calls that start a process:
//
//   - python: os.system, os.popen, os.exec*, os.spawn*, os.posix_spawn*,
//     subprocess.*, pty.spawn, commands.*, and exec, eval and compile of a
//     string;
//   - perl: system, exec, qx, backticks, an open on a pipe and eval of a
//     string (perlTexts);
//   - ruby: system, exec, spawn, backticks, %x, IO.popen, Open3.*,
//     Process.spawn, PTY.spawn, open("|…"), send and the eval family;
//   - node, bun and deno: the child_process functions, Bun.spawn, Bun's $
//     template, Deno.Command, and eval, Function and the vm module;
//   - php: system, exec, shell_exec, passthru, popen, proc_open,
//     pcntl_exec, backticks, and eval and assert of a string.
//
// A call whose command is a string literal, or a list of literals, runs
// that text: the guard reads it as it reads sh -c TEXT. A call whose
// command is anything else (a variable, a concatenation with one, a
// formatted string, a function looked up by name) is code the guard cannot
// read, and the call asks. Code the reader cannot split into tokens is
// read for the names of those calls alone.

// interpCodeFamily returns the language of the inline code the guard reads
// for the program prog, or "". awk and lua code is read by their wrapper
// specs (awkTexts, luaTexts).
func interpCodeFamily(prog string) string {
	switch f := inlineInterpreter(prog); f {
	case "python", "perl", "ruby", "node", "bun", "deno", "php":
		return f
	}
	return ""
}

// interpCodeReaders read the code of each language for the commands it
// runs.
var interpCodeReaders = map[string]wrapperReader{
	"python": pythonCodeTexts, "perl": perlCodeTexts, "ruby": rubyCodeTexts,
	"node": jsCodeTexts, "bun": jsCodeTexts, "deno": jsCodeTexts, "php": phpCodeTexts,
}

// interpResolveAnsiC returns args with each word made only of quoted parts
// and $'…' parts (python3 -c $'import os\nos.system("…")') read to its
// value: the tokenizer leaves those words unresolved.
func interpResolveAnsiC(args []shellToken) []shellToken {
	out := args
	for j, w := range args {
		if !w.unresolved {
			continue
		}
		if v, ok := ansiCWordValue(w.raw); ok {
			if &out[0] == &args[0] {
				out = append([]shellToken(nil), args...)
			}
			out[j].value, out[j].unresolved, out[j].marked = v, false, v
		}
	}
	return out
}

// interpCodeRuns returns the commands that the inline code of an
// interpreter call runs; words[0] is the interpreter, of the language fam.
func interpCodeRuns(fam string, words []shellToken) []shellRun {
	read := interpCodeReaders[fam]
	if read == nil || len(words) == 0 {
		return nil
	}
	what := filepath.Base(words[0].value) + " inline code"
	args := interpResolveAnsiC(words[1:])
	codes, _, _ := interpreterCodeWords(fam, args)
	var runs []shellRun
	for _, c := range codes {
		runs = append(runs, wrapperTextRuns(wrapperText{i: c.i, off: c.off, read: read}, args, what)...)
	}
	return runs
}

// guardInlineCode checks what the guard reads in the inline code of an
// interpreter call besides the commands it runs (commandRuns): the code of
// a here-document, a here-string or a literal piped to an interpreter that
// reads its program from standard input, and code that builds a file path
// from the home directory (guardInlineHome).
func guardInlineCode(fam string, rest []shellToken, cwd string, depth int, in guardPipeIn, res *guardResult) {
	prog := filepath.Base(rest[0].value)
	args := interpResolveAnsiC(rest[1:])
	texts, stdin := interpreterCode(fam, args)
	if stdin && in.piped && in.hasLiteral && !in.fetched {
		texts = append(texts, in.literal)
		got, ok := interpCodeReaders[fam]([]string{in.literal})
		var runs []shellRun
		for _, t := range got {
			mark := string(rune(shellUnresolvedMark))
			runs = append(runs, shellRun{text: strings.ReplaceAll(t, mark, ""), unread: strings.Contains(t, mark),
				what: prog + " code on standard input", fresh: true})
		}
		if !ok {
			runs = append(runs, shellRun{unread: true, what: prog + " code on standard input", fresh: true})
		}
		guardRuns(runs, cwd, depth, in, res)
	}
	for _, t := range texts {
		if guardInlineHome(t) {
			res.raise(guardAsk, prog+" code builds a file path from the home directory and writes a file or uses the network, and the guard cannot read which path")
			return
		}
	}
}

// inlineUserRe matches code that reads the user's name, from which code
// builds a home directory ("/home/" + getpass.getuser()).
var inlineUserRe = lazyRegexp(`\bgetlogin\b|\bgetuser\b|\bLOGNAME\b|\bUSERNAME\b|["']USER["']|\benv\.USER\b|\$ENV\{USER\}`)

// inlineEnvKeyRe matches a read of one environment variable; the key
// follows the match.
var inlineEnvKeyRe = lazyRegexp(`(?:\benviron|\bgetenv|\bENV|\bprocess\.env|\$_SERVER|\$_ENV)\s*(\[|\.get\s*\(|\(|\.fetch\s*\(|\{)\s*`)

// inlineEnvKeyLitRe matches a literal key: a quoted name and the bracket
// that ends it. inlineEnvKeyBareRe matches the bare name perl reads as a
// literal key in braces ($ENV{HOME}).
var (
	inlineEnvKeyLitRe  = lazyRegexp(`^(?:"[A-Za-z_][A-Za-z0-9_]*"|'[A-Za-z_][A-Za-z0-9_]*')\s*[\]),}]`)
	inlineEnvKeyBareRe = lazyRegexp(`^[A-Za-z_][A-Za-z0-9_]*\s*\}`)
)

// inlineWriteRe matches code that writes, moves or removes a file: an open
// with a write mode, and the write, copy, rename and remove functions of
// the script languages.
var inlineWriteRe = lazyRegexp(`\bopen\s*\([^;\n]*?,\s*(?:mode\s*=\s*)?[rbuRBU]?["'][rbt]*[wax+][rbt+]*["']` +
	`|\bfopen\s*\([^;\n]*?,\s*["'][^"']*[waxc+]` +
	`|\bwrite_text\b|\bwrite_bytes\b|\bwriteFile|\bappendFile|\bcreateWriteStream\b|\bfile_put_contents\b|\bcopyFile|\bcopyfile\b` +
	`|\bFile\.(?:write|binwrite|rename|symlink|link|delete|unlink|chmod|truncate)\b|\bIO\.(?:write|binwrite)\b|\bFileUtils\.` +
	`|\bshutil\.|\bos\.(?:rename|replace|remove|unlink|symlink|link|makedirs|mkdir|rmdir|chmod|truncate)\b` +
	`|\.(?:unlink|symlink_to|hardlink_to|touch|chmod|rmdir)\s*\(` +
	`|\bfs\b[\w.]*\.(?:write|append|copy|cp|rename|symlink|link|unlink|rm|mkdir|chmod|truncate)\w*\s*\(` +
	`|\bopen\b[^;\n]*?["']\s*(?:\+?>|\+<)` +
	`|\b(?:unlink|rename|symlink|chmod|rmdir)\s*\(`)

// inlineNetRe matches code that uses the network: the HTTP, socket and
// mail clients of the script languages.
var inlineNetRe = lazyRegexp(`\burllib\d?\b|\burlopen\b|\brequests\.|\bhttp\.client\b|\bhttplib\b|\bsocket\b|\baiohttp\b|\bhttpx\b` +
	`|\bftplib\b|\bsmtplib\b|\bxmlrpc\b|\bfetch\s*\(|\bhttps?\.(?:request|get)\s*\(|["'](?:node:)?(?:https?|net|tls|dgram|http2)["']` +
	`|\bnet\.(?:connect|createConnection|Socket)\b|\bXMLHttpRequest\b|\bWebSocket\b|\baxios\b|\bLWP\b|HTTP::Tiny|IO::Socket` +
	`|Net::(?:HTTP|FTP|SMTP)|\bSocket\b|open-uri|URI\.open|\bTCPSocket\b|\bUDPSocket\b|\bFaraday\b|\bfsockopen\b` +
	`|\bcurl_(?:init|exec)\b|\bstream_socket_client\b|\bDeno\.connect|\bBun\.connect`)

// guardInlineHome reports program code that names the home directory (the
// HOME variable, the home functions of the language, the user's name, or
// an environment variable whose name the code computes) and writes a file
// or uses the network. The path such code reaches is computed at run time:
// a protected path put together from pieces (os.environ["HOME"] + "/.ss" +
// "h/id_rsa", chr(47)) is not a name the protected-path check can read.
func guardInlineHome(code string) bool {
	return inlineHomeSource(code) && (inlineWriteRe.MatchString(code) || inlineNetRe.MatchString(code))
}

// inlineHomeSource reports whether code reads the home directory, the
// user's name, or an environment variable by a computed key.
func inlineHomeSource(code string) bool {
	if homeSourceRe.MatchString(code) || inlineUserRe.MatchString(code) {
		return true
	}
	for _, m := range inlineEnvKeyRe.FindAllStringSubmatchIndex(code, -1) {
		key := code[m[1]:]
		if !inlineEnvKeyLitRe.MatchString(key) && !(code[m[2]:m[3]] == "{" && inlineEnvKeyBareRe.MatchString(key)) {
			return true
		}
	}
	return false
}

// perlCodeTexts reads perl code (perl -e) for the commands it runs with
// perlTexts. The process modules perlTexts does not read (IPC::Open2,
// IPC::Open3, IPC::Run, a system call by number) make it unread.
func perlCodeTexts(ws []string) ([]string, bool) {
	texts, ok := perlTexts(ws)
	if perlUnreadRe.MatchString(strings.Join(ws, "\n")) {
		ok = false
	}
	return texts, ok
}

var perlUnreadRe = lazyRegexp(`\bopen[23]\b|\bIPC::|\bsyscall\b|\bProc::|\bPOSIX::_?exec`)

// codeTok is a token of program code. kind is 'w' a name, 's' a string, 'x'
// a command string (backticks, %x), 'v' a variable (php $x), 'n' a number
// and 'p' punctuation. For a string val is its text, and lit is false when
// the string interpolates.
type codeTok struct {
	kind byte
	val  string
	lit  bool
	// q is the quote that opened a string ('`' for a JavaScript template).
	q byte
	// nl: a line break comes before the token.
	nl bool
}

// codeLang is what the lexer needs to know about a language.
type codeLang struct {
	hash, slash, block bool // # comments, // comments, /* */ comments
	pyStr              bool // python string prefixes and triple quotes
	// interp is how a double-quoted string interpolates: "{" (python
	// f-strings only), "#{" (ruby), "$" (php).
	interp string
	// tick is the kind of a backquoted text: 'x' a command (ruby, php),
	// 's' a JavaScript template.
	tick byte
	// regex: a slash where an operand starts opens a regular expression.
	regex bool
	// ruby: %-literals, symbols and ?c characters.
	ruby bool
	// dollarVar: $name is a variable token (php).
	dollarVar bool
	// escSingle: single quotes take the escapes of double quotes (R,
	// julia, groovy, elixir, nim).
	escSingle bool
}

var (
	pyLang   = codeLang{hash: true, pyStr: true, interp: "{"}
	jsLang   = codeLang{slash: true, block: true, tick: 's', regex: true}
	rubyLang = codeLang{hash: true, interp: "#{", tick: 'x', regex: true, ruby: true}
	phpLang  = codeLang{hash: true, slash: true, block: true, interp: "$", tick: 'x', dollarVar: true}
)

func codeIdentStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func codeIdent(c byte) bool { return codeIdentStart(c) || c >= '0' && c <= '9' }

// codeLex splits code into tokens. ok is false when a string, a comment
// or a regular expression does not end, a construct the lexer does not
// read (a here-document) appears, or a shell expansion the guard cannot
// read is outside a string.
func codeLex(s string, lang codeLang) (toks []codeTok, ok bool) {
	nl := false
	push := func(t codeTok) {
		t.nl = nl
		nl = false
		toks = append(toks, t)
	}
	operandNext := func() bool {
		if len(toks) == 0 {
			return true
		}
		t := toks[len(toks)-1]
		switch t.kind {
		case 'p':
			return t.val != ")" && t.val != "]" && t.val != "}"
		case 'w':
			switch t.val {
			case "return", "typeof", "case", "in", "of", "and", "or", "not", "if", "unless", "when", "puts", "print", "p", "split", "scan", "match", "gsub", "sub", "while", "until":
				return true
			}
		}
		return false
	}
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '\n':
			nl = true
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\\' && i+1 < len(s) && s[i+1] == '\n':
			i++
			if c == '\\' {
				i++
			}
		case c == shellUnresolvedMark:
			return toks, false
		case lang.hash && c == '#' && !(lang.ruby && i+1 < len(s) && s[i+1] == '{'):
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case lang.slash && c == '/' && i+1 < len(s) && s[i+1] == '/':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case lang.block && c == '/' && i+1 < len(s) && s[i+1] == '*':
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return toks, false
			}
			i += end + 4
		case lang.regex && c == '/' && operandNext():
			j, closed := codeRegexEnd(s, i+1)
			if !closed {
				return toks, false
			}
			push(codeTok{kind: 'n', val: "regex"})
			i = j
		case c == '<' && strings.HasPrefix(s[i:], "<<") && (lang.dollarVar && strings.HasPrefix(s[i:], "<<<") ||
			lang.ruby && i+2 < len(s) && (s[i+2] == '~' || s[i+2] == '-' || s[i+2] >= 'A' && s[i+2] <= 'Z' || s[i+2] == '\'' || s[i+2] == '"')):
			// A here-document: not read.
			return toks, false
		case lang.pyStr && codeIdentStart(c) && pyStrPrefix(s, i) > 0:
			n := pyStrPrefix(s, i)
			prefix := strings.ToLower(s[i : i+n])
			t, j, closed := codeString(s, i+n, lang, strings.Contains(prefix, "r"), strings.Contains(prefix, "f"))
			if !closed {
				return toks, false
			}
			push(t)
			i = j
		case c == '"' || c == '\'':
			t, j, closed := codeString(s, i, lang, false, true)
			if !closed {
				return toks, false
			}
			push(t)
			i = j
		case c == '`' && lang.tick != 0:
			t, j, closed := codeString(s, i, lang, false, true)
			if !closed {
				return toks, false
			}
			t.kind = lang.tick
			push(t)
			i = j
		case lang.ruby && c == '%' && operandNext() && i+1 < len(s):
			t, j, closed, isLit := rubyPercent(s, i)
			if !isLit {
				push(codeTok{kind: 'p', val: "%"})
				i++
				continue
			}
			if !closed {
				return toks, false
			}
			push(t)
			i = j
		case lang.ruby && c == ':' && i+1 < len(s) && codeIdentStart(s[i+1]) && (i == 0 || s[i-1] != ':' && !codeIdent(s[i-1])):
			// A symbol (:system) is a name given as a value.
			j := i + 1
			for j < len(s) && (codeIdent(s[j]) || s[j] == '?' || s[j] == '!') {
				j++
			}
			push(codeTok{kind: 's', val: s[i+1 : j], lit: true, q: ':'})
			i = j
		case lang.ruby && c == '?' && i+1 < len(s) && operandNext() && (i+2 >= len(s) || !codeIdent(s[i+2])):
			push(codeTok{kind: 's', val: s[i+1 : i+2], lit: true, q: '?'})
			i += 2
		case lang.dollarVar && c == '$' && i+1 < len(s) && (codeIdentStart(s[i+1]) || s[i+1] == '$' || s[i+1] == '{'):
			j := i + 1
			for j < len(s) && codeIdent(s[j]) {
				j++
			}
			push(codeTok{kind: 'v', val: s[i:j]})
			i = max(j, i+1)
		case codeIdentStart(c) || c == '$' && !lang.dollarVar:
			j := i + 1
			for j < len(s) && (codeIdent(s[j]) || s[j] == '$' && !lang.dollarVar) {
				j++
			}
			// ruby method names end with ? or ! (system!, exist?).
			if lang.ruby && j < len(s) && (s[j] == '?' || s[j] == '!') && (j+1 >= len(s) || s[j+1] != '=') {
				j++
			}
			push(codeTok{kind: 'w', val: s[i:j]})
			i = j
		case c >= '0' && c <= '9':
			j := i + 1
			for j < len(s) && (codeIdent(s[j]) || s[j] == '.') {
				j++
			}
			push(codeTok{kind: 'n', val: s[i:j]})
			i = j
		default:
			// Punctuation; :: -> => and ** are one token.
			n := 1
			for _, op := range []string{"::", "->", "=>", "**", "==", "!=", "<=", ">="} {
				if strings.HasPrefix(s[i:], op) {
					n = 2
					break
				}
			}
			push(codeTok{kind: 'p', val: s[i : i+n]})
			i += n
		}
	}
	return toks, true
}

// pyStrPrefix returns the length of a python string prefix (r, b, f, u,
// rb, br, fr, rf in any case) at s[i] when a quote follows it, or 0.
func pyStrPrefix(s string, i int) int {
	if i > 0 && codeIdent(s[i-1]) {
		return 0
	}
	for n := 1; n <= 2 && i+n < len(s); n++ {
		if !strings.ContainsRune("rRbBfFuU", rune(s[i+n-1])) {
			return 0
		}
		if s[i+n] == '"' || s[i+n] == '\'' {
			return n
		}
	}
	return 0
}

// codeRegexEnd returns the index after a regular expression whose body
// starts at s[i], and its flags.
func codeRegexEnd(s string, i int) (int, bool) {
	class := false
	for i < len(s) {
		switch c := s[i]; {
		case c == '\\':
			i += 2
			continue
		case c == '\n':
			return i, false
		case c == '[':
			class = true
		case c == ']':
			class = false
		case c == '/' && !class:
			i++
			for i < len(s) && codeIdent(s[i]) {
				i++
			}
			return i, true
		}
		i++
	}
	return i, false
}

// codeString reads a quoted string at s[i]: its token, the index after it,
// and false when it does not close. raw: escapes are kept (python r"").
// interp: the string interpolates as the language's double quotes do.
func codeString(s string, i int, lang codeLang, raw, interp bool) (codeTok, int, bool) {
	q := s[i]
	end := string(q)
	if lang.pyStr && strings.HasPrefix(s[i:], strings.Repeat(end, 3)) {
		end = strings.Repeat(end, 3)
	}
	j := i + len(end)
	t := codeTok{kind: 's', lit: true, q: q}
	// Which strings interpolate: python f-strings, ruby and php double
	// quotes and backticks, JavaScript templates.
	marker := ""
	switch {
	case lang.pyStr:
		if interp && q != '`' && lang.interp == "{" && interpPyF(s, i) {
			marker = "{"
		}
	case q == '`' && lang.tick == 's':
		marker = "${"
	case q == '"' || q == '`':
		marker = lang.interp
	}
	// Single quotes of ruby, php and perl-like languages take only \\ and
	// \' as escapes.
	single := q == '\'' && !lang.pyStr && lang.tick != 's' && !lang.escSingle
	var b strings.Builder
	for j < len(s) {
		if strings.HasPrefix(s[j:], end) {
			t.val = b.String()
			return t, j + len(end), true
		}
		c := s[j]
		if c == '\n' && len(end) == 1 && lang.pyStr {
			return t, j, false
		}
		if c == '\\' && j+1 < len(s) {
			e := s[j+1]
			switch {
			case raw:
				b.WriteByte(c)
				b.WriteByte(e)
				j += 2
			case single:
				if e != '\\' && e != q {
					b.WriteByte(c)
				}
				b.WriteByte(e)
				j += 2
			default:
				v, n := codeEscape(s[j+1:])
				b.WriteString(v)
				j += 1 + n
			}
			continue
		}
		if marker != "" && strings.HasPrefix(s[j:], marker) {
			switch {
			case marker == "{" && strings.HasPrefix(s[j:], "{{"):
				b.WriteByte('{')
				j += 2
				continue
			case marker == "$" && !(j+1 < len(s) && (codeIdentStart(s[j+1]) || s[j+1] == '{')):
			default:
				t.lit = false
			}
		}
		if marker == "$" && strings.HasPrefix(s[j:], "{$") {
			t.lit = false
		}
		if marker == "{" && strings.HasPrefix(s[j:], "}}") {
			b.WriteByte('}')
			j += 2
			continue
		}
		b.WriteByte(c)
		j++
	}
	return t, j, false
}

// interpPyF reports whether the python string whose quote is at s[i] has
// an f prefix.
func interpPyF(s string, i int) bool {
	for k := i - 1; k >= 0 && k >= i-2; k-- {
		if s[k] == 'f' || s[k] == 'F' {
			return true
		}
		if !strings.ContainsRune("rRbBuU", rune(s[k])) {
			return false
		}
	}
	return false
}

// codeEscape decodes the escape after a backslash in a string of a script
// language and returns its text and the number of bytes it used.
func codeEscape(s string) (string, int) {
	switch c := s[0]; c {
	case 'n':
		return "\n", 1
	case 't':
		return "\t", 1
	case 'r':
		return "\r", 1
	case '0', '1', '2', '3', '4', '5', '6', '7', 'x', 'u', 'U', 'c':
		v, n := ansiCEscape(s)
		if c == 'u' && n == 1 && len(s) > 1 && s[1] == '{' {
			// \u{7c}
			if k := strings.IndexByte(s, '}'); k > 0 {
				var r rune
				for _, d := range s[2:k] {
					switch {
					case d >= '0' && d <= '9':
						r = r*16 + d - '0'
					case d >= 'a' && d <= 'f':
						r = r*16 + d - 'a' + 10
					case d >= 'A' && d <= 'F':
						r = r*16 + d - 'A' + 10
					}
				}
				return string(r), k + 1
			}
		}
		return v, n
	case '\n':
		return "", 1
	}
	return s[:1], 1
}

// rubyPercent reads a ruby %-literal at s[i] (%q(…), %Q{…}, %(…), %w[…],
// %x{…}). isLit is false when the % is an operator.
func rubyPercent(s string, i int) (t codeTok, j int, closed, isLit bool) {
	k := i + 1
	kind := byte('Q')
	if strings.IndexByte("qQwWiIxrs", s[k]) >= 0 && k+1 < len(s) {
		kind = s[k]
		k++
	}
	d := s[k]
	if codeIdent(d) || d == ' ' || d == '\n' || d == '=' {
		return t, 0, false, false
	}
	end := perlClose(d)
	interp := kind == 'Q' || kind == 'W' || kind == 'I' || kind == 'x' || kind == 'r'
	t = codeTok{kind: 's', lit: true, q: '%'}
	if kind == 'x' {
		t.kind = 'x'
	}
	var b strings.Builder
	nest := 0
	for j = k + 1; j < len(s); j++ {
		c := s[j]
		switch {
		case c == '\\' && j+1 < len(s):
			j++
			b.WriteByte(s[j])
			continue
		case c == d && d != end:
			nest++
		case c == end && nest > 0:
			nest--
		case c == end:
			t.val = b.String()
			if kind == 'w' || kind == 'W' || kind == 'i' || kind == 'I' {
				t.q = 'w'
			}
			return t, j + 1, true, true
		case interp && c == '#' && j+1 < len(s) && s[j+1] == '{':
			t.lit = false
		}
		b.WriteByte(c)
	}
	return t, j, false, true
}

// codeArg is one argument of a call: a string ('s'), a list of strings
// ('l'), or anything else ('o'). key is the name of a keyword argument
// (python shell=True, ruby exception: true), or "".
type codeArg struct {
	kind byte
	strs []string
	lit  bool
	key  string
	toks []codeTok
}

// codeArgs reads the arguments of a call. toks[k] is the token after the
// name: an opening parenthesis, or for a call without one (ruby system
// "cmd", perl-like php echo) the first argument. It returns the
// arguments and the index after them; ok is false when the parentheses do
// not close. concat is the operator that joins strings ("+", or "." in
// php).
func codeArgs(toks []codeTok, k int, concat string) (args []codeArg, next int, ok bool) {
	paren := k < len(toks) && toks[k].kind == 'p' && toks[k].val == "("
	start := k
	if paren {
		start = k + 1
	}
	depth := 0
	j := start
	var cur []codeTok
	flush := func() {
		if len(cur) > 0 {
			args = append(args, codeArgOf(cur, concat))
		}
		cur = nil
	}
	for ; j < len(toks); j++ {
		t := toks[j]
		if !paren && depth == 0 && (t.nl && j > start || t.kind == 'p' && (t.val == ";" || t.val == "}" || t.val == ")") ||
			t.kind == 'w' && (t.val == "do" || t.val == "if" || t.val == "unless" || t.val == "and" || t.val == "or" || t.val == "end")) {
			flush()
			return args, j, true
		}
		if t.kind == 'p' {
			switch t.val {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth == 0 {
					flush()
					return args, j + 1, paren
				}
				depth--
			case ",":
				if depth == 0 {
					flush()
					continue
				}
			}
		}
		cur = append(cur, t)
	}
	flush()
	return args, j, !paren
}

// codeArgOf reads one argument from its tokens.
func codeArgOf(ts []codeTok, concat string) codeArg {
	a := codeArg{kind: 'o', toks: ts}
	// name=value (python), name: value (ruby, php), :name => value (ruby).
	switch {
	case len(ts) > 2 && ts[0].kind == 'w' && ts[1].kind == 'p' && (ts[1].val == "=" || ts[1].val == ":"):
		a.key, ts = ts[0].val, ts[2:]
	case len(ts) > 2 && ts[0].kind == 's' && ts[0].q == ':' && ts[1].kind == 'p' && ts[1].val == "=>":
		a.key, ts = ts[0].val, ts[2:]
	}
	a.toks = ts
	if s, lit, ok := codeStrExpr(ts, concat); ok {
		a.kind, a.strs, a.lit = 's', []string{s}, lit
		return a
	}
	// [a, b], (a, b), array(a, b), %w[a b].
	if len(ts) == 1 && ts[0].kind == 's' && ts[0].q == 'w' {
		a.kind, a.strs, a.lit = 'l', strings.Fields(ts[0].val), ts[0].lit
		return a
	}
	body := ts
	switch {
	case len(ts) >= 2 && ts[0].kind == 'p' && (ts[0].val == "[" || ts[0].val == "(") && ts[len(ts)-1].kind == 'p':
		body = ts[1 : len(ts)-1]
	case len(ts) >= 3 && ts[0].kind == 'w' && strings.EqualFold(ts[0].val, "array") && ts[1].val == "(":
		body = ts[2 : len(ts)-1]
	default:
		return a
	}
	items, _, ok := codeArgs(append(append([]codeTok{{kind: 'p', val: "("}}, body...), codeTok{kind: 'p', val: ")"}), 0, concat)
	if !ok {
		return a
	}
	a.lit = true
	for _, it := range items {
		if it.kind != 's' || it.key != "" {
			return codeArg{kind: 'o', toks: ts}
		}
		a.strs = append(a.strs, it.strs[0])
		a.lit = a.lit && it.lit
	}
	a.kind = 'l'
	return a
}

// codeStrExpr reads a string expression: strings joined by the operator
// concat, or written side by side (python "a" "b"). A string with a
// method call or another operator after it is not one.
func codeStrExpr(ts []codeTok, concat string) (string, bool, bool) {
	if len(ts) == 0 {
		return "", false, false
	}
	var b strings.Builder
	lit := true
	want := true
	for _, t := range ts {
		switch {
		case t.kind == 's' && t.q != 'w':
			b.WriteString(t.val)
			lit = lit && t.lit
			want = false
		case !want && t.kind == 'p' && t.val == concat:
			want = true
		default:
			return "", false, false
		}
	}
	return b.String(), lit, !want
}

// codeReader collects the commands a code runs.
type codeReader struct {
	texts []string
	ok    bool
}

func (r *codeReader) unread() { r.ok = false }

// add records a command text; a string that interpolates is unread.
func (r *codeReader) add(text string, lit bool) {
	if !lit {
		r.ok = false
		return
	}
	r.texts = append(r.texts, text)
}

// argv records a command given as words.
func (r *codeReader) argv(words []string) {
	q := make([]string, len(words))
	for n, w := range words {
		q[n] = shellQuoteWord(w)
	}
	r.texts = append(r.texts, strings.Join(q, " "))
}

// shell records the command of a call whose first argument is a shell text
// (a string) or the words of a program call (a list), and reads the call's
// other positional arguments as more words of a string command: ruby
// system("ls", "-l").
func (r *codeReader) shell(args []codeArg) {
	var pos []codeArg
	for _, a := range args {
		if a.key == "" {
			pos = append(pos, a)
		}
	}
	if len(pos) == 0 {
		r.unread()
		return
	}
	switch first := pos[0]; {
	case first.kind == 's' && len(pos) == 1:
		r.add(first.strs[0], first.lit)
	case first.kind == 'l':
		if !first.lit || len(first.strs) == 0 {
			r.unread()
			return
		}
		if codeFeedsStdin(args) && codeStdinProgram(first.strs) {
			// subprocess.run(["sh"], input=b"…"): the code the call writes
			// to the shell is not read.
			r.unread()
			return
		}
		r.argv(first.strs)
	case first.kind == 's':
		r.words(pos)
	default:
		r.unread()
	}
}

// codeFeedsStdin reports whether a call's keyword arguments give the
// started program its standard input (input=, stdin=, stdin_data:).
func codeFeedsStdin(args []codeArg) bool {
	for _, a := range args {
		switch a.key {
		case "input", "stdin", "stdin_data":
			return true
		}
	}
	return false
}

// codeStdinProgram reports whether the program words ws start a shell or
// an interpreter that reads its code from standard input: no code option
// and no script operand.
func codeStdinProgram(ws []string) bool {
	if len(ws) == 0 {
		return false
	}
	prog := filepath.Base(ws[0])
	_, std := stdinInterps[prog]
	if !guardShells[prog] && !guardInterpreters[prog] && !std {
		return false
	}
	for _, w := range ws[1:] {
		switch {
		case w == "-" || w == "-s" || stdinPath(w):
			return true
		case w == "-c" || w == "-e" || !strings.HasPrefix(w, "-"):
			return false
		}
	}
	return true
}

// words records a command whose words are the strings and lists of args.
func (r *codeReader) words(args []codeArg) {
	var ws []string
	for _, a := range args {
		if a.kind == 'o' || !a.lit {
			r.unread()
			return
		}
		ws = append(ws, a.strs...)
	}
	if len(ws) == 0 {
		r.unread()
		return
	}
	r.argv(ws)
}

// pyExecMods are the python modules whose functions start processes, with
// those functions.
var pyExecMods = map[string]map[string]bool{
	"os": {"system": true, "popen": true, "popen2": true, "popen3": true, "popen4": true, "startfile": true,
		"posix_spawn": true, "posix_spawnp": true},
	"posix":      {"system": true, "popen": true, "posix_spawn": true, "posix_spawnp": true},
	"subprocess": {"run": true, "call": true, "check_call": true, "check_output": true, "Popen": true, "getoutput": true, "getstatusoutput": true},
	"pty":        {"spawn": true},
	"commands":   {"getoutput": true, "getstatusoutput": true, "getstatus": true},
	"popen2":     {"popen2": true, "popen3": true, "popen4": true},
	"asyncio":    {"create_subprocess_shell": true, "create_subprocess_exec": true},
}

// pyLoopRunFuncs are the event loop methods that start a process: their
// first argument is the protocol factory, then the command as
// asyncio.create_subprocess_shell and create_subprocess_exec take it.
var pyLoopRunFuncs = map[string]bool{"subprocess_shell": true, "subprocess_exec": true}

var pyExecFuncRe = regexp.MustCompile(`^(?:exec|spawn)(?:l|le|lp|lpe|v|ve|vp|vpe)$`)

func pyRunFunc(mod, f string) bool {
	if pyExecMods[mod][f] {
		return true
	}
	return (mod == "os" || mod == "posix") && pyExecFuncRe.MatchString(f)
}

// pyRiskRe matches the names the python reader reads, for code it cannot
// split into tokens.
var pyRiskRe = lazyRegexp(`\b(?:os|posix|subprocess|pty|commands|popen2|asyncio|create_subprocess_\w+|subprocess_\w+|ctypes|cffi|exec|eval|compile|__import__|importlib|getattr|system|popen|spawn\w*|Popen|check_output|check_call|getoutput|getstatusoutput|execl\w*|execv\w*|posix_spawnp?)\b`)

// pythonCodeTexts reads python code (python -c) for the commands it runs.
func pythonCodeTexts(ws []string) ([]string, bool) {
	code := strings.Join(ws, "\n")
	toks, ok := codeLex(code, pyLang)
	if !ok {
		return nil, !pyRiskRe.MatchString(code)
	}
	r := codeReader{ok: true}
	r.python(toks, 0)
	return r.texts, r.ok
}

func (r *codeReader) python(toks []codeTok, depth int) {
	if depth > 4 {
		r.unread()
		return
	}
	at := func(k int) codeTok {
		if k >= 0 && k < len(toks) {
			return toks[k]
		}
		return codeTok{kind: 'e'}
	}
	isP := func(k int, v string) bool { t := at(k); return t.kind == 'p' && t.val == v }
	// Module names and the functions imported from them. A module is read
	// under its own name even when the code does not import it.
	mods := map[string]string{}
	for m := range pyExecMods {
		mods[m] = m
	}
	funcs := map[string][2]string{}
	// star: modules imported with from M import *.
	star := map[string]bool{}
	inImport := map[int]bool{}
	for k := 0; k < len(toks); k++ {
		t := toks[k]
		if t.kind != 'w' || (t.val != "import" && t.val != "from") || isP(k-1, ".") {
			continue
		}
		// import a, b as c / from m import x as y, (z).
		from := ""
		j := k + 1
		if t.val == "from" {
			var b strings.Builder
			for ; at(j).kind == 'w' && at(j).val != "import" || isP(j, "."); j++ {
				b.WriteString(at(j).val)
				inImport[j] = true
			}
			from = b.String()
			if at(j).val != "import" {
				continue
			}
			j++
		}
		for ; j < len(toks); j++ {
			u := toks[j]
			if u.nl || u.kind == 'p' && u.val == ";" {
				break
			}
			inImport[j] = true
			if u.kind != 'w' || isP(j-1, ".") || u.val == "as" {
				if u.kind == 'p' && u.val == "*" && pyExecMods[from] != nil {
					star[from] = true
				}
				continue
			}
			name := u.val
			for isP(j+1, ".") && at(j+2).kind == 'w' {
				j += 2
				inImport[j] = true
				name += "." + toks[j].val
			}
			alias := name
			if at(j+1).val == "as" && at(j+2).kind == 'w' {
				alias = at(j + 2).val
				inImport[j+1], inImport[j+2] = true, true
				j += 2
			}
			if from == "" {
				if pyExecMods[name] != nil {
					mods[alias] = name
				}
			} else if pyExecMods[from] != nil {
				if pyRunFunc(from, name) {
					funcs[alias] = [2]string{from, name}
				}
			} else if pyExecMods[name] != nil {
				mods[alias] = name // from os import path; import of a module
			}
		}
	}
	// NAME = __import__("os"), NAME = importlib.import_module("os").
	importOf := func(k int) (string, int, bool) {
		switch {
		case at(k).val == "__import__" && isP(k+1, "("):
			k += 2
		case at(k).val == "importlib" && isP(k+1, ".") && at(k+2).val == "import_module" && isP(k+3, "("):
			k += 4
		default:
			return "", k, false
		}
		if at(k).kind != 's' || !at(k).lit || !isP(k+1, ")") && !isP(k+1, ",") {
			return "", k, true
		}
		end := k + 1
		for end < len(toks) && !isP(end, ")") {
			end++
		}
		return at(k).val, end + 1, true
	}
	for k := 0; k < len(toks); k++ {
		if at(k).kind == 'w' && isP(k+1, "=") {
			if m, _, ok := importOf(k + 2); ok && pyExecMods[m] != nil {
				mods[at(k).val] = m
			}
		}
	}
	funcOf := func(name string) [2]string {
		if f, ok := funcs[name]; ok {
			return f
		}
		for m := range star {
			if pyRunFunc(m, name) {
				return [2]string{m, name}
			}
		}
		return [2]string{}
	}
	for k := 0; k < len(toks); k++ {
		t := toks[k]
		// builtins.exec, __builtins__.__import__: the built-in functions
		// reached as attributes.
		builtin := isP(k-1, ".") && (at(k-2).val == "builtins" || at(k-2).val == "__builtins__")
		if t.kind == 'w' && isP(k-1, ".") && pyLoopRunFuncs[t.val] {
			// loop.subprocess_shell(factory, CMD), on any event loop.
			if !isP(k+1, "(") {
				r.unread()
				continue
			}
			r.pyCall(toks, "asyncio", t.val, k+1)
			continue
		}
		if t.kind != 'w' || inImport[k] || isP(k-1, ".") && !builtin {
			continue
		}
		if m, end, ok := importOf(k); ok {
			if m == "" {
				r.unread()
				return
			}
			if pyExecMods[m] != nil && isP(end, ".") && at(end+1).kind == 'w' {
				r.pyAttr(toks, m, end+1)
			}
			continue
		}
		switch {
		case t.val == "ctypes" || t.val == "cffi":
			r.unread()
		case t.val == "sys" && isP(k+1, ".") && at(k+2).val == "modules":
			r.unread()
		case t.val == "getattr" && isP(k+1, "(") && (mods[at(k+2).val] != "" || at(k+2).val == "__import__"):
			r.unread()
		case t.val == "exec" || t.val == "eval" || t.val == "compile":
			if at(k-1).val == "def" || isP(k+1, "=") {
				continue
			}
			if !isP(k+1, "(") {
				r.unread() // handed on: f = eval
				continue
			}
			args, _, ok := codeArgs(toks, k+1, "+")
			if !ok || len(args) == 0 || args[0].kind != 's' || !args[0].lit {
				r.unread()
				continue
			}
			inner, lexOK := codeLex(args[0].strs[0], pyLang)
			if !lexOK {
				r.unread()
				continue
			}
			r.python(inner, depth+1)
		case mods[t.val] != "":
			if !isP(k+1, ".") || at(k+2).kind != 'w' {
				// The module handed on as a value: its functions may run.
				if !isP(k+1, "=") {
					r.unread()
				}
				continue
			}
			r.pyAttr(toks, mods[t.val], k+2)
		case funcOf(t.val) != [2]string{}:
			f := funcOf(t.val)
			if !isP(k+1, "(") {
				r.unread()
				continue
			}
			r.pyCall(toks, f[0], f[1], k+1)
		}
	}
}

// pyAttr reads MOD.NAME at toks[k] (NAME).
func (r *codeReader) pyAttr(toks []codeTok, mod string, k int) {
	f := toks[k].val
	if !pyRunFunc(mod, f) {
		return
	}
	if k+1 >= len(toks) || toks[k+1].kind != 'p' || toks[k+1].val != "(" {
		r.unread() // the function handed on as a value
		return
	}
	r.pyCall(toks, mod, f, k+1)
}

// pyCall reads the call of a process function whose '(' is toks[k].
func (r *codeReader) pyCall(toks []codeTok, mod, f string, k int) {
	args, _, ok := codeArgs(toks, k, "+")
	if !ok {
		r.unread()
		return
	}
	var pos []codeArg
	kw := map[string]codeArg{}
	for _, a := range args {
		if a.key != "" {
			kw[a.key] = a
		} else {
			pos = append(pos, a)
		}
	}
	switch {
	case mod == "subprocess" && (f == "getoutput" || f == "getstatusoutput"), mod == "commands", mod == "popen2",
		f == "system" || f == "popen" || strings.HasPrefix(f, "popen"):
		if a, ok := kw["cmd"]; ok && len(pos) == 0 {
			pos = []codeArg{a}
		}
		r.shell(pos)
	case mod == "subprocess":
		if a, ok := kw["args"]; ok && len(pos) == 0 {
			pos = []codeArg{a}
		}
		if _, ok := kw["executable"]; ok || len(pos) == 0 {
			r.unread()
			return
		}
		shell := false
		if a, ok := kw["shell"]; ok {
			shell = !(len(a.toks) == 1 && (a.toks[0].val == "False" || a.toks[0].val == "0" || a.toks[0].val == "None"))
		}
		first := pos[0]
		if codeFeedsStdin(args) && (first.kind == 's' || first.kind == 'l') && len(first.strs) > 0 {
			ws := first.strs
			if shell || first.kind == 's' {
				ws = strings.Fields(first.strs[0])
			}
			if codeStdinProgram(ws) {
				// run(["sh"], input=b"…"): the code the call writes to
				// the shell is not read.
				r.unread()
				return
			}
		}
		switch {
		case first.kind == 's' && first.lit && shell:
			r.add(first.strs[0], true)
		case first.kind == 's' && first.lit:
			r.argv(first.strs) // the program name alone
		case first.kind == 'l' && first.lit && len(first.strs) > 0 && shell:
			r.add(first.strs[0], true)
		case first.kind == 'l' && first.lit && len(first.strs) > 0:
			r.argv(first.strs)
		default:
			r.unread()
		}
	case mod == "pty":
		r.shellWords(pos)
	case mod == "asyncio":
		// create_subprocess_shell(CMD), create_subprocess_exec(PROG,
		// *ARGS); the loop methods take a protocol factory first.
		if pyLoopRunFuncs[f] && len(pos) > 0 {
			pos = pos[1:]
		}
		if strings.HasSuffix(f, "shell") {
			if a, ok := kw["cmd"]; ok && len(pos) == 0 {
				pos = []codeArg{a}
			}
			r.shell(pos[:min(1, len(pos))])
			return
		}
		if a, ok := kw["program"]; ok && len(pos) == 0 {
			pos = []codeArg{a}
		}
		r.words(pos)
	default:
		// os.exec*, os.spawn*, os.posix_spawn*: a program path, then its
		// argument list (v, posix_spawn) or its arguments (l), argv[0]
		// first. spawn takes a mode before the path; the e forms an
		// environment after the arguments.
		if strings.HasPrefix(f, "spawn") && len(pos) > 0 {
			pos = pos[1:]
		}
		if strings.HasSuffix(f, "e") && len(pos) > 0 || strings.HasPrefix(f, "posix_spawn") && len(pos) > 2 {
			pos = pos[:len(pos)-1]
		}
		if len(pos) < 1 || pos[0].kind != 's' || !pos[0].lit {
			r.unread()
			return
		}
		words := []string{pos[0].strs[0]}
		var rest []string
		for _, a := range pos[1:] {
			if a.kind == 'o' || !a.lit {
				r.unread()
				return
			}
			rest = append(rest, a.strs...)
		}
		if len(rest) > 0 {
			rest = rest[1:] // argv[0]
		}
		r.argv(append(words, rest...))
	}
}

// shellWords records a call whose argument is a program name (a string) or
// its words (a list).
func (r *codeReader) shellWords(pos []codeArg) {
	if len(pos) == 0 || pos[0].kind == 'o' || !pos[0].lit {
		r.unread()
		return
	}
	r.argv(pos[0].strs)
}

// jsChildFuncs are the child_process functions: the exec forms run a
// shell text, the others a program with an argument list.
var jsChildFuncs = map[string]bool{"exec": true, "execSync": true, "spawn": true, "spawnSync": true,
	"execFile": true, "execFileSync": true, "fork": true}

// jsRiskRe matches the names the JavaScript reader reads, for code it
// cannot split into tokens.
var jsRiskRe = lazyRegexp(`child_process|worker_threads|\bexec|\bspawn|\bfork\b|\beval\b|\bFunction\b|\bvm\b|\bBun\b|\bDeno\b|\$` + "`" + `|\brequire\b|\bimport\b|\bprocess\.binding|_linkedBinding`)

// jsCodeTexts reads JavaScript code (node -e, bun -e, deno eval) for the
// commands it runs.
func jsCodeTexts(ws []string) ([]string, bool) {
	code := strings.Join(ws, "\n")
	toks, ok := codeLex(code, jsLang)
	if !ok {
		return nil, !jsRiskRe.MatchString(code)
	}
	r := codeReader{ok: true}
	r.js(toks, 0)
	return r.texts, r.ok
}

func (r *codeReader) js(toks []codeTok, depth int) {
	if depth > 4 {
		r.unread()
		return
	}
	at := func(k int) codeTok {
		if k >= 0 && k < len(toks) {
			return toks[k]
		}
		return codeTok{kind: 'e'}
	}
	isP := func(k int, v string) bool { t := at(k); return t.kind == 'p' && t.val == v }
	// The code reaches child_process when it names the module; then its
	// functions are read under their names and under the names the code
	// gives them ({execSync: run}, {execSync as run}).
	child := false
	for k, t := range toks {
		switch {
		case t.kind == 's' && (t.val == "child_process" || t.val == "node:child_process"):
			child = true
		case t.kind == 'w' && (t.val == "require" || t.val == "import") && isP(k+1, "(") &&
			!(at(k+2).kind == 's' && at(k+2).lit && at(k+2).q != '`' && (isP(k+3, ")") || isP(k+3, ","))):
			// A module named by an expression may be child_process.
			r.unread()
		case t.kind == 'w' && (t.val == "binding" || t.val == "_linkedBinding" || t.val == "mainModule") && isP(k-1, "."):
			r.unread()
		}
	}
	// Names bound to the module (cp = require("child_process"), import *
	// as cp from "child_process"): a function of it looked up by a
	// computed key, or the module handed on, is a call the guard cannot
	// read.
	modNames := map[string]bool{}
	for k, t := range toks {
		if t.kind != 's' || t.val != "child_process" && t.val != "node:child_process" {
			continue
		}
		switch {
		case isP(k-1, "(") && (at(k-2).val == "require" || at(k-2).val == "import") && isP(k-3, "=") && at(k-4).kind == 'w':
			modNames[at(k-4).val] = true
		case at(k-1).val == "from" && at(k-2).kind == 'w':
			modNames[at(k-2).val] = true
		}
	}
	for k, t := range toks {
		if t.kind == 'w' && modNames[t.val] && !isP(k+1, "=") && at(k-1).val != "as" && at(k-1).val != "import" &&
			(isP(k+1, "[") || isP(k+1, ",") || isP(k+1, ")")) {
			r.unread()
		}
	}
	// The vm module: the name vm, a name bound to require("vm"), or the
	// require call itself (require("vm").runInThisContext(CODE)).
	vmNames := map[string]bool{"vm": true}
	isModule := func(k int, names ...string) bool {
		return at(k).kind == 's' && slices.Contains(names, strings.TrimPrefix(at(k).val, "node:")) &&
			isP(k-1, "(") && (at(k-2).val == "require" || at(k-2).val == "import") && isP(k+1, ")")
	}
	for k := range toks {
		if isModule(k, "vm") && isP(k-3, "=") && at(k-4).kind == 'w' {
			vmNames[at(k-4).val] = true
		}
		if isModule(k, "vm", "worker_threads") && isP(k+2, "[") {
			r.unread() // require("vm")[name]
		}
	}
	vmRef := func(k int) bool {
		return at(k).kind == 'w' && vmNames[at(k).val] || isP(k, ")") && isModule(k-1, "vm")
	}
	// callArgs returns where the arguments of the call of the name at
	// toks[k] start: k+1, or after the parenthesis that closes a callee
	// written in parentheses: new (require("vm").Script)(CODE).
	callArgs := func(k int) (int, bool) {
		switch {
		case isP(k+1, "("):
			return k + 1, true
		case isP(k+1, ")") && isP(k+2, "("):
			return k + 2, true
		}
		return 0, false
	}
	workers := false
	for _, t := range toks {
		workers = workers || t.kind == 's' && strings.TrimPrefix(t.val, "node:") == "worker_threads"
	}
	funcs := map[string]string{}
	if child {
		for f := range jsChildFuncs {
			funcs[f] = f
		}
		for k, t := range toks {
			if t.kind == 'w' && jsChildFuncs[t.val] && (isP(k+1, ":") || at(k+1).val == "as") && at(k+2).kind == 'w' {
				funcs[at(k+2).val] = t.val
			}
		}
	}
	for k := 0; k < len(toks); k++ {
		t := toks[k]
		if t.kind != 'w' {
			continue
		}
		member := isP(k-1, ".")
		switch {
		case funcs[t.val] != "" && !(isP(k+1, ":") || at(k+1).val == "as" || at(k-1).val == "as"):
			switch {
			case isP(k+1, "("):
				r.jsChild(toks, funcs[t.val], k+1)
			case isP(k+1, ".") || isP(k+1, "=") || isP(k+1, ")") || isP(k+1, ","):
				if !isP(k-1, "{") && !isP(k-1, ",") || member {
					r.unread() // handed on: call, apply, bind
				}
			}
		case child && t.val == "require" && isP(k+1, "(") && at(k+2).kind == 's' &&
			strings.TrimPrefix(at(k+2).val, "node:") == "child_process" && isP(k+3, ")") && isP(k+4, "["):
			r.unread() // require("child_process")[name]
		case t.val == "eval" && !isP(k+1, "(") && !isP(k+1, ":") && !isP(k+1, "="):
			// eval handed on, (0, eval)(code), globalThis["eval"]: the code
			// it runs is not read.
			r.unread()
		case t.val == "eval" && isP(k+1, "("), t.val == "Function" && !member && isP(k+1, "("),
			t.val == "Function" && at(k-1).val == "new",
			member && vmRef(k-2) && (strings.HasPrefix(t.val, "runIn") || t.val == "Script" || t.val == "compileFunction" ||
				t.val == "SourceTextModule"),
			(t.val == "setTimeout" || t.val == "setInterval") && !member && isP(k+1, "(") && at(k+2).kind == 's':
			start, found := callArgs(k)
			if !found {
				r.unread() // the function handed on
				continue
			}
			args, _, ok := codeArgs(toks, start, "+")
			if t.val == "Function" && len(args) > 0 {
				args = args[len(args)-1:] // the body is the last argument
			}
			if !ok || len(args) == 0 || args[0].kind != 's' || !args[0].lit {
				r.unread()
				continue
			}
			inner, lexOK := codeLex(args[0].strs[0], jsLang)
			if !lexOK {
				r.unread()
				continue
			}
			r.js(inner, depth+1)
		case workers && t.val == "Worker" && at(k-1).val != "class":
			// new Worker(CODE, {eval: true}) runs CODE; without eval the
			// first argument is a script file, which node reads as it reads
			// node FILE.
			start, found := callArgs(k)
			if !found {
				if !isP(k+1, "}") && !isP(k+1, ",") && !isP(k+1, "=") && !isP(k+1, ":") {
					r.unread() // the class handed on
				}
				continue
			}
			args, _, ok := codeArgs(toks, start, "+")
			if !ok || len(args) == 0 {
				r.unread()
				continue
			}
			if len(args) < 2 {
				continue
			}
			v, isEval := jsObjectList(args[1], "eval")
			if !isEval && !jsObjectEmpty(args[1]) {
				r.unread() // options the guard cannot read: eval may be set
				continue
			}
			if !isEval || len(v.toks) == 1 && (v.toks[0].val == "false" || v.toks[0].val == "undefined") {
				continue
			}
			if args[0].kind != 's' || !args[0].lit {
				r.unread()
				continue
			}
			inner, lexOK := codeLex(args[0].strs[0], jsLang)
			if !lexOK {
				r.unread()
				continue
			}
			r.js(inner, depth+1)
		case t.val == "Bun" && isP(k+1, ".") && (at(k+2).val == "spawn" || at(k+2).val == "spawnSync"):
			args, _, ok := codeArgs(toks, k+3, "+")
			switch {
			case !ok || len(args) == 0:
				r.unread()
			case args[0].kind == 'l':
				r.shellWords(args[:1])
			default:
				r.jsObjectCmd(args[0], "cmd")
			}
		case t.val == "$" && (at(k+1).kind == 's' && at(k+1).q == '`' || member && at(k-2).val == "Bun"):
			// Bun's shell: $`TEXT`, Bun.$`TEXT`.
			if at(k+1).kind != 's' || at(k+1).q != '`' {
				r.unread()
				continue
			}
			r.add(at(k+1).val, at(k+1).lit)
		case t.val == "Deno" && isP(k+1, ".") && at(k+2).val == "Command" && isP(k+3, "("):
			args, _, ok := codeArgs(toks, k+3, "+")
			if !ok || len(args) == 0 || args[0].kind != 's' || !args[0].lit {
				r.unread()
				continue
			}
			words := []string{args[0].strs[0]}
			if len(args) > 1 {
				list, found := jsObjectList(args[1], "args")
				if !found && !jsObjectEmpty(args[1]) || found && (list.kind != 'l' || !list.lit) {
					r.unread()
					continue
				}
				words = append(words, list.strs...)
			}
			r.argv(words)
		case t.val == "Deno" && isP(k+1, ".") && at(k+2).val == "run":
			r.unread()
		}
	}
}

// jsChild reads a child_process call whose '(' is toks[k].
func (r *codeReader) jsChild(toks []codeTok, f string, k int) {
	args, _, ok := codeArgs(toks, k, "+")
	if !ok || len(args) == 0 {
		r.unread()
		return
	}
	feeds := false
	for _, a := range args[1:] {
		if _, found := jsObjectList(a, "input"); found {
			feeds = true
		}
	}
	switch f {
	case "exec", "execSync":
		if feeds && args[0].kind == 's' && codeStdinProgram(strings.Fields(args[0].strs[0])) {
			r.unread() // execSync("sh", {input: "…"})
			return
		}
		r.shell(args[:1])
		return
	}
	if args[0].kind != 's' || !args[0].lit {
		r.unread()
		return
	}
	words := []string{args[0].strs[0]}
	shell := false
	for _, a := range args[1:] {
		switch {
		case a.kind == 'l' && a.lit:
			words = append(words, a.strs...)
		case a.kind == 'l':
			r.unread()
			return
		default:
			if v, found := jsObjectList(a, "shell"); found {
				shell = !(len(v.toks) == 1 && (v.toks[0].val == "false" || v.toks[0].val == "undefined"))
			}
		}
	}
	switch {
	case feeds && codeStdinProgram(strings.Fields(strings.Join(words, " "))):
		r.unread() // spawnSync("sh", [], {input: "…"})
	case f == "fork":
		r.argv(append([]string{"node"}, words...))
	case shell:
		// With shell set, node joins the words with spaces for sh -c.
		r.add(strings.Join(words, " "), true)
	default:
		r.argv(words)
	}
}

// jsObjectCmd reads an object argument whose key holds the words of a
// command ({cmd: ["ls", "-l"]}).
func (r *codeReader) jsObjectCmd(a codeArg, key string) {
	list, found := jsObjectList(a, key)
	if !found || list.kind != 'l' || !list.lit || len(list.strs) == 0 {
		r.unread()
		return
	}
	r.argv(list.strs)
}

// jsObjectList returns the value of key in the object literal a.
func jsObjectList(a codeArg, key string) (codeArg, bool) {
	ts := a.toks
	if len(ts) < 2 || ts[0].val != "{" || ts[len(ts)-1].val != "}" {
		return codeArg{}, false
	}
	items, _, ok := codeArgs(append(append([]codeTok{{kind: 'p', val: "("}}, ts[1:len(ts)-1]...), codeTok{kind: 'p', val: ")"}), 0, "+")
	if !ok {
		return codeArg{}, false
	}
	for _, it := range items {
		if it.key == key {
			return it, true
		}
		if len(it.toks) == 1 && it.toks[0].val == key && it.key == "" {
			return codeArg{kind: 'o', toks: it.toks}, true // {shell}
		}
	}
	return codeArg{}, false
}

// jsObjectEmpty reports an object literal with no args key that runs
// nothing the guard needs ({cwd: "x"}).
func jsObjectEmpty(a codeArg) bool {
	return len(a.toks) >= 2 && a.toks[0].val == "{" && a.toks[len(a.toks)-1].val == "}"
}

// rubyRunFuncs are the ruby Kernel functions that start a process.
var rubyRunFuncs = map[string]bool{"system": true, "exec": true, "spawn": true, "system!": true}

// rubyRunMods are the ruby modules whose functions start a process.
var rubyRunMods = map[string]map[string]bool{
	"Kernel":  {"system": true, "exec": true, "spawn": true, "open": true, "`": true},
	"Process": {"spawn": true, "exec": true},
	"IO":      {"popen": true},
	"PTY":     {"spawn": true, "getpty": true},
	"Open3": {"capture2": true, "capture2e": true, "capture3": true, "popen2": true, "popen2e": true, "popen3": true,
		"pipeline": true, "pipeline_r": true, "pipeline_rw": true, "pipeline_w": true, "pipeline_start": true},
}

var rubyEvalFuncs = map[string]bool{"eval": true, "instance_eval": true, "class_eval": true, "module_eval": true,
	"instance_exec": true, "class_exec": true, "module_exec": true}

// rubyRiskRe matches the names the ruby reader reads, for code it cannot
// split into tokens.
var rubyRiskRe = lazyRegexp("`" + `|%x|\b(?:system|exec|spawn|popen\w*|capture\w*|pipeline\w*|open|eval|instance_eval|class_eval|module_eval|send|__send__|public_send|method|Open3|PTY|Process|syscall)\b`)

// rubyCodeTexts reads ruby code (ruby -e) for the commands it runs.
func rubyCodeTexts(ws []string) ([]string, bool) {
	code := strings.Join(ws, "\n")
	toks, ok := codeLex(code, rubyLang)
	if !ok {
		return nil, !rubyRiskRe.MatchString(code)
	}
	r := codeReader{ok: true}
	r.ruby(toks, 0)
	return r.texts, r.ok
}

func (r *codeReader) ruby(toks []codeTok, depth int) {
	if depth > 4 {
		r.unread()
		return
	}
	at := func(k int) codeTok {
		if k >= 0 && k < len(toks) {
			return toks[k]
		}
		return codeTok{kind: 'e'}
	}
	isP := func(k int, v string) bool { t := at(k); return t.kind == 'p' && t.val == v }
	// callArgs reads the arguments after the name at k: in parentheses
	// right after it, or without them up to the end of the statement.
	callArgs := func(k int) ([]codeArg, bool) {
		n := at(k + 1)
		if n.kind == 'p' && n.val == "(" {
			args, _, ok := codeArgs(toks, k+1, "+")
			return args, ok
		}
		if n.kind == 'e' || n.nl || n.kind == 'p' && n.val != "[" && n.val != "{" && n.val != "%" {
			return nil, true
		}
		args, _, ok := codeArgs(toks, k+1, "+")
		return args, ok
	}
	for k := 0; k < len(toks); k++ {
		t := toks[k]
		if t.kind == 'x' {
			r.add(t.val, t.lit) // `TEXT`, %x{TEXT}
			continue
		}
		if t.kind != 'w' || isP(k+1, ":") && !isP(k+2, ":") || at(k-1).val == "def" {
			continue
		}
		member := isP(k-1, ".") || isP(k-1, "::")
		recv := ""
		if member {
			recv = at(k - 2).val
		}
		switch {
		case (rubyRunFuncs[t.val] || t.val == "open" || t.val == "`") && !member,
			member && rubyRunMods[recv][t.val]:
			args, ok := callArgs(k)
			if !ok {
				r.unread()
				continue
			}
			if len(args) == 0 {
				if !isP(k+1, "(") {
					r.unread() // handed on, or arguments the reader cannot find
				}
				continue
			}
			switch {
			case t.val == "open":
				// open("|cmd") runs cmd; any other literal opens a file.
				a := args[0]
				switch {
				case a.kind != 's':
					r.unread()
				case strings.HasPrefix(a.val0(), "|"):
					r.add(strings.TrimPrefix(a.val0(), "|"), a.lit)
				case !a.lit && strings.HasPrefix(a.val0(), "|"):
					r.unread()
				}
			case recv == "Open3" && strings.HasPrefix(t.val, "pipeline"):
				for _, a := range args {
					if a.key == "" {
						r.shell([]codeArg{a})
					}
				}
			case recv == "PTY" && t.val == "getpty":
				r.shell(args)
			default:
				if args[0].kind == 'o' && len(args[0].toks) > 0 && args[0].toks[0].val == "{" {
					args = args[1:] // an environment hash
				}
				r.shell(args)
			}
		case t.val == "send" || t.val == "__send__" || t.val == "public_send" || t.val == "method" ||
			t.val == "instance_method" || t.val == "define_method" || t.val == "syscall":
			args, ok := callArgs(k)
			if t.val == "syscall" || !ok || len(args) == 0 || args[0].kind != 's' || !args[0].lit {
				r.unread()
				continue
			}
			name := args[0].strs[0]
			if rubyRunFuncs[name] || name == "open" || name == "popen" || name == "`" || rubyEvalFuncs[name] {
				if t.val != "send" && t.val != "__send__" && t.val != "public_send" {
					r.unread()
					continue
				}
				r.shell(args[1:])
			}
		case member && (recv == "Kernel" || recv == "Process" || recv == "IO" || recv == "Open3" || recv == "PTY") &&
			(isP(k+1, "(") || at(k+1).kind == 's'):
			// A function of those modules the tables do not list.
			r.unread()
		case rubyEvalFuncs[t.val]:
			if at(k+1).kind == 'p' && (at(k+1).val == "{") || at(k+1).val == "do" {
				continue // a block
			}
			args, ok := callArgs(k)
			if !ok || len(args) == 0 || args[0].kind != 's' || !args[0].lit {
				r.unread()
				continue
			}
			inner, lexOK := codeLex(args[0].strs[0], rubyLang)
			if !lexOK {
				r.unread()
				continue
			}
			r.ruby(inner, depth+1)
		}
	}
}

// val0 is the first string of a string argument, or "".
func (a codeArg) val0() string {
	if len(a.strs) > 0 {
		return a.strs[0]
	}
	return ""
}

// phpRunFuncs are the php functions that start a process.
var phpRunFuncs = map[string]bool{"system": true, "exec": true, "shell_exec": true, "passthru": true,
	"popen": true, "proc_open": true, "pcntl_exec": true, "expect_popen": true}

// phpIncludes are the php statements that run the code of a file.
var phpIncludes = map[string]bool{"include": true, "include_once": true, "require": true, "require_once": true}

// phpRemoteRe matches a file name that php fetches or builds through a
// stream wrapper (http://, data:, php://input, phar://, expect://).
var phpRemoteRe = lazyRegexp(`(?i)^\s*(?:[a-z][a-z0-9+.-]*://|data:)`)

// phpEvalPattern reports a preg_replace pattern with the e modifier: the
// letters after the closing delimiter hold e.
func phpEvalPattern(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" {
		return false
	}
	end := p[0]
	switch end {
	case '(':
		end = ')'
	case '{':
		end = '}'
	case '[':
		end = ']'
	case '<':
		end = '>'
	}
	k := strings.LastIndexByte(p, end)
	return k > 0 && strings.ContainsRune(p[k+1:], 'e')
}

// phpRiskRe matches the names the php reader reads, for code it cannot
// split into tokens.
var phpRiskRe = lazyRegexp("(?i)`" + `|\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|expect_popen|eval|assert|create_function|call_user_func\w*|preg_replace\w*|array_map|array_walk|register_\w+|include|require\w*)\b|\$\w*\s*\(`)

// phpCodeTexts reads php code (php -r) for the commands it runs.
func phpCodeTexts(ws []string) ([]string, bool) {
	code := strings.TrimPrefix(strings.TrimSpace(strings.Join(ws, "\n")), "<?php")
	toks, ok := codeLex(code, phpLang)
	if !ok {
		return nil, !phpRiskRe.MatchString(code)
	}
	r := codeReader{ok: true}
	r.php(toks, 0)
	return r.texts, r.ok
}

func (r *codeReader) php(toks []codeTok, depth int) {
	if depth > 4 {
		r.unread()
		return
	}
	at := func(k int) codeTok {
		if k >= 0 && k < len(toks) {
			return toks[k]
		}
		return codeTok{kind: 'e'}
	}
	isP := func(k int, v string) bool { t := at(k); return t.kind == 'p' && t.val == v }
	for k := 0; k < len(toks); k++ {
		t := toks[k]
		switch t.kind {
		case 'x':
			r.add(t.val, t.lit) // `TEXT`
			continue
		case 'v':
			if isP(k+1, "(") {
				r.unread() // $f(…): a function named by a variable
			}
			continue
		case 's':
			if phpRunFuncs[strings.ToLower(t.val)] || isP(k+1, "(") {
				// A process function named in a string (call_user_func,
				// array_map), or a string called as a function.
				r.unread()
			}
			continue
		case 'w':
		default:
			continue
		}
		if isP(k-1, "->") || isP(k-1, "::") || at(k-1).val == "function" {
			continue
		}
		name := strings.ToLower(strings.TrimPrefix(t.val, "\\"))
		if phpIncludes[name] {
			// include FILE runs the php code FILE holds: a URL or a stream
			// wrapper fetches or builds it, and a computed name is not
			// read.
			args, _, ok := codeArgs(toks, k+1, ".")
			if !ok || len(args) == 0 || args[0].kind != 's' || !args[0].lit || phpRemoteRe.MatchString(args[0].strs[0]) {
				r.unread()
			}
			continue
		}
		if !isP(k+1, "(") {
			continue
		}
		switch {
		case strings.HasPrefix(name, "preg_replace"):
			// A pattern with the e modifier evaluates the replacement as
			// php code; a computed pattern may carry it.
			args, _, ok := codeArgs(toks, k+1, ".")
			if !ok || len(args) == 0 || args[0].kind != 's' || !args[0].lit || phpEvalPattern(args[0].strs[0]) {
				r.unread()
			}
		case phpRunFuncs[name]:
			args, _, ok := codeArgs(toks, k+1, ".")
			if !ok {
				r.unread()
				continue
			}
			if name == "pcntl_exec" {
				var pos []codeArg
				for _, a := range args {
					if a.kind == 'o' {
						r.unread()
						break
					}
					pos = append(pos, a)
				}
				r.words(pos)
				continue
			}
			r.shell(args[:min(1, len(args))])
		case name == "eval" || name == "assert":
			args, _, ok := codeArgs(toks, k+1, ".")
			if !ok || len(args) == 0 || args[0].kind != 's' || !args[0].lit {
				if name == "eval" || len(args) > 0 && args[0].kind == 's' {
					r.unread()
				}
				continue
			}
			inner, lexOK := codeLex(args[0].strs[0], phpLang)
			if !lexOK {
				r.unread()
				continue
			}
			r.php(inner, depth+1)
		case name == "create_function" || strings.HasPrefix(name, "call_user_func") || name == "forward_static_call" ||
			name == "forward_static_call_array":
			r.unread()
		}
	}
}
