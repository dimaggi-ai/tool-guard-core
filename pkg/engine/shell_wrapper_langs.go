package engine

import (
	"encoding/base64"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Readers of the option languages that wrappers run shell text from
// (wrapperSpec.read, own and rest; shell_wrappers.go). Each reads marked
// words, which hold shellUnresolvedMark at each expansion the guard cannot
// read, and returns the shell texts they run. ok is false when the reader
// cannot tell all that runs.

const wrapperMark = string(rune(shellUnresolvedMark))

// sshOptionTexts reads an ssh -o value, KEY=VALUE or KEY VALUE with KEY in
// any case (ssh_config(5)). ProxyCommand, LocalCommand and
// KnownHostsCommand run VALUE with the user's shell.
func sshOptionTexts(ws []string) ([]string, bool) {
	v := strings.TrimLeft(ws[0], " \t")
	key, val := v, ""
	if k := strings.IndexAny(v, " \t="); k >= 0 {
		key = v[:k]
		val = strings.TrimLeft(v[k:], " \t")
		val = strings.TrimLeft(strings.TrimPrefix(val, "="), " \t")
	}
	if strings.Contains(key, wrapperMark) {
		return nil, false
	}
	switch strings.ToLower(key) {
	case "proxycommand", "localcommand", "knownhostscommand":
		return []string{val}, true
	}
	return nil, true
}

// fzfActionRe finds a fzf --bind action that runs its argument as a shell
// command: KEY:ACTION(ARG) or ACTION+ACTION(ARG), with any of the
// delimiters fzf(1) accepts, or ACTION:ARG to the end.
var fzfActionRe = lazyRegexp(`(?i)[:+]((?:bg-)?transform(?:-[a-z]+(?:-[a-z]+)*)?|execute(?:-silent|-multi)?|become|reload(?:-sync)?|preview|change-preview|change-info-command)([(\[{<~!@#$%^&*;/|:])`)

// fzfBindTexts reads a fzf --bind value for the commands its actions run.
// The argument ends at the first closing delimiter, as fzf reads it. A
// transform action runs fzf actions that its command prints, which the
// guard cannot read.
func fzfBindTexts(ws []string) ([]string, bool) {
	v := ws[0]
	var texts []string
	ok := true
	for pos := 0; pos < len(v); {
		m := fzfActionRe.FindStringSubmatchIndex(v[pos:])
		if m == nil {
			break
		}
		name := strings.ToLower(v[pos+m[2] : pos+m[3]])
		open := v[pos+m[4]]
		start := pos + m[5]
		end := len(v)
		if open != ':' {
			closer := map[byte]byte{'(': ')', '[': ']', '{': '}', '<': '>'}[open]
			if closer == 0 {
				closer = open
			}
			if k := strings.IndexByte(v[start:], closer); k >= 0 {
				end = start + k
			}
		}
		texts = append(texts, v[start:end])
		if name == "transform" || name == "bg-transform" {
			ok = false
		}
		pos = min(end+1, len(v))
	}
	return texts, ok
}

// gdbCommandTexts reads a gdb -ex command for the shell texts it runs:
// shell, !, pipe and |, make, and run and start, whose arguments a shell
// expands. Commands that run other code the guard cannot read (python,
// guile, eval, source, define, alias, compile, $_shell, a call of system
// in the debuggee) make it unread.
func gdbCommandTexts(ws []string) ([]string, bool) {
	return gdbCommand(ws[0], 0)
}

func gdbCommand(s string, depth int) ([]string, bool) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return nil, true
	}
	if depth > 8 || strings.Contains(s, "$_shell") {
		return nil, false
	}
	switch s[0] {
	case '!':
		return []string{s[1:]}, true
	case '|':
		return gdbPipe(s[1:], depth)
	}
	n := 0
	for n < len(s) && (isAlnumByte(s[n]) || s[n] == '-' || s[n] == '_') {
		n++
	}
	word, rest := strings.ToLower(s[:n]), strings.TrimLeft(s[n:], " \t")
	abbrev := func(full string, least int) bool {
		return len(word) >= least && strings.HasPrefix(full, word)
	}
	switch {
	case word == "":
		return nil, !strings.HasPrefix(s, wrapperMark)
	case abbrev("shell", 3):
		return []string{rest}, true
	case abbrev("pipe", 3):
		return gdbPipe(rest, depth)
	case abbrev("make", 3):
		return []string{"make " + rest}, true
	case word == "r" || abbrev("run", 2) || abbrev("start", 5) || word == "starti":
		return []string{": " + rest}, true
	case word == "py" || word == "pi" || word == "gu" || abbrev("python", 3) || abbrev("python-interactive", 7) ||
		abbrev("guile", 3) || abbrev("eval", 3) || abbrev("source", 3) || abbrev("define", 3) ||
		abbrev("alias", 3) || abbrev("compile", 3) || abbrev("expression", 4):
		return nil, false
	case word == "p" || word == "call" || word == "output" || word == "printf" || abbrev("print", 3) || abbrev("set", 3):
		for _, f := range []string{"system", "popen", "exec"} {
			if strings.Contains(rest, f) {
				return nil, false
			}
		}
	}
	return nil, !strings.Contains(s, wrapperMark)
}

// gdbPipe reads `pipe [COMMAND] | SHELL_COMMAND` and `pipe -d DELIM
// COMMAND DELIM SHELL_COMMAND`: COMMAND is a gdb command.
func gdbPipe(s string, depth int) ([]string, bool) {
	s = strings.TrimLeft(s, " \t")
	delim := "|"
	if strings.HasPrefix(s, "-d") {
		f := strings.Fields(s[2:])
		if len(f) == 0 {
			return nil, false
		}
		delim = f[0]
		s = strings.TrimLeft(strings.TrimLeft(s[2:], " \t")[len(delim):], " \t")
	}
	cmd, sh, found := strings.Cut(s, delim)
	if !found {
		return []string{s}, true
	}
	texts, ok := gdbCommand(cmd, depth+1)
	return append(texts, sh), ok
}

func isAlnumByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// tclScriptTexts reads a Tcl script (expect -c) for the shell texts its
// spawn, exec, system and open "|..." commands run. Every braced word and
// bracketed substitution is read as a script too, since it may be one (an
// expect action, a proc body). A command whose name comes from a
// substitution, an argument of spawn, exec or system that does, and the
// commands that run code built at run time (eval, uplevel, subst, source,
// interp, rename …) make it unread.
func tclScriptTexts(ws []string) ([]string, bool) {
	var t tclReader
	t.script(ws[0], 0)
	return t.texts, !t.bad
}

type tclReader struct {
	texts []string
	bad   bool
}

type tclWord struct {
	text string
	dyn  bool
}

var tclDynamic = map[string]bool{
	"eval": true, "uplevel": true, "subst": true, "source": true, "interp": true, "namespace": true,
	"apply": true, "rename": true, "after": true, "trace": true, "load": true, "package": true,
	"unknown": true, "tailcall": true, "coroutine": true, "yieldto": true, "auto_load": true,
	"exp_interpreter": true, "interpreter": true, "fileevent": true, "chan": true,
}

func (t *tclReader) script(s string, depth int) {
	if depth > 16 {
		t.bad = true
		return
	}
	i := 0
	for i < len(s) {
		for i < len(s) && strings.IndexByte(" \t\r\n;", s[i]) >= 0 {
			i++
		}
		if i < len(s) && s[i] == '#' {
			for i < len(s) && s[i] != '\n' {
				if s[i] == '\\' {
					i++
				}
				i++
			}
			continue
		}
		var words []tclWord
		for i < len(s) && s[i] != '\n' && s[i] != ';' {
			switch {
			case s[i] == ' ' || s[i] == '\t' || s[i] == '\r':
				i++
				continue
			case s[i] == '\\' && i+1 < len(s) && s[i+1] == '\n':
				i += 2
				continue
			}
			w, n := t.word(s[i:], depth)
			words = append(words, w)
			i += n
		}
		t.command(words)
	}
}

// word reads one Tcl word at the start of s and returns it and its length.
func (t *tclReader) word(s string, depth int) (tclWord, int) {
	var w tclWord
	i := 0
	if strings.HasPrefix(s, "{*}") && len(s) > 3 && s[3] != ' ' && s[3] != '\t' {
		w.dyn = true // argument expansion
		i = 3
	}
	if i < len(s) && s[i] == '{' {
		end := tclClose(s, i, '{', '}')
		w.text = s[i+1 : end]
		t.script(w.text, depth+1)
		w.dyn = w.dyn || strings.Contains(w.text, wrapperMark)
		return w, min(end+1, len(s))
	}
	quoted := i < len(s) && s[i] == '"'
	if quoted {
		i++
	}
	var b strings.Builder
	for i < len(s) {
		c := s[i]
		if quoted && c == '"' {
			i++
			break
		}
		if !quoted && (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';') {
			break
		}
		switch c {
		case '\\':
			if i+1 < len(s) {
				b.WriteByte(tclEscape(s[i+1]))
				i += 2
				continue
			}
		case '[':
			end := tclClose(s, i, '[', ']')
			t.script(s[i+1:end], depth+1)
			w.dyn = true
			i = min(end+1, len(s))
			continue
		case '$':
			w.dyn = true
		case shellUnresolvedMark:
			w.dyn = true
		}
		b.WriteByte(c)
		i++
	}
	w.text = b.String()
	return w, max(i, 1)
}

// tclClose returns the index of the byte that closes the open byte at
// s[i], counting nested pairs and skipping backslash escapes, or len(s).
func tclClose(s string, i int, open, close byte) int {
	depth := 0
	for ; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case open:
			depth++
		case close:
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return len(s)
}

func tclEscape(c byte) byte {
	switch c {
	case 'n':
		return '\n'
	case 't':
		return '\t'
	case 'r':
		return '\r'
	}
	return c
}

func (t *tclReader) command(words []tclWord) {
	if len(words) == 0 {
		return
	}
	if words[0].dyn {
		t.bad = true
		return
	}
	name := strings.TrimPrefix(words[0].text, "::")
	args := words[1:]
	argv := func(quote bool) (string, bool) {
		parts := make([]string, 0, len(args))
		for _, a := range args {
			if a.dyn {
				return "", false
			}
			switch {
			case !quote:
				parts = append(parts, a.text)
			case a.text != "" && strings.IndexByte("|<>&", a.text[0]) >= 0, strings.HasPrefix(a.text, "2>"):
				parts = append(parts, a.text) // exec redirections and pipes
			default:
				parts = append(parts, shellQuoteWord(a.text))
			}
		}
		return strings.Join(parts, " "), true
	}
	switch {
	case tclDynamic[name]:
		t.bad = true
		return
	case name == "spawn" || name == "exp_spawn":
		for len(args) > 0 && strings.HasPrefix(args[0].text, "-") {
			switch args[0].text {
			case "-open", "-leaveopen":
				return // spawns no program
			case "-ignore":
				args = args[min(2, len(args)):]
				continue
			}
			args = args[1:]
		}
	case name == "exec":
		for len(args) > 0 && strings.HasPrefix(args[0].text, "-") && !args[0].dyn {
			done := args[0].text == "--"
			args = args[1:]
			if done {
				break
			}
		}
	case name == "system" || name == "exp_system":
		text, ok := argv(false)
		t.add(text, ok)
		return
	case name == "open":
		if len(args) > 0 && (args[0].dyn || strings.HasPrefix(args[0].text, "|")) {
			t.add(strings.TrimPrefix(args[0].text, "|"), !args[0].dyn)
		}
		return
	default:
		return
	}
	text, ok := argv(true)
	t.add(text, ok)
}

func (t *tclReader) add(text string, ok bool) {
	if !ok {
		t.bad = true
		return
	}
	t.texts = append(t.texts, text)
}

// makeAssignRe matches a make variable assignment: a command-line word
// VAR=VALUE or a makefile statement (make --eval).
var makeAssignRe = lazyRegexp(`^\s*([^\s:#=!?+]+)\s*(:::=|::=|:=|\?=|\+=|!=|=)`)

// makeWordTexts reads a word of a make call: a VAR=VALUE assignment is a
// makefile statement, any other word a target.
func makeWordTexts(ws []string) ([]string, bool) {
	if !makeAssignRe.MatchString(ws[0]) {
		return nil, true
	}
	return makeStatements(ws[0], 0)
}

// makeEvalTexts reads a make --eval value. A statement that holds an
// expansion the guard cannot read is not known.
func makeEvalTexts(ws []string) ([]string, bool) {
	if strings.Contains(ws[0], wrapperMark) {
		return nil, false
	}
	return makeStatements(ws[0], 0)
}

// makeStatements reads makefile statements for the shell texts they run:
// VAR != TEXT, $(shell TEXT) and $(eval STATEMENT) in any value, a
// SHELL or .SHELLFLAGS value (make runs each recipe with them), and the
// recipe of a rule. A text with a make reference the guard cannot expand,
// and an include or define, make it unread.
func makeStatements(s string, depth int) ([]string, bool) {
	if depth > 8 {
		return nil, false
	}
	var texts []string
	ok := true
	add := func(ts []string, k bool) {
		texts = append(texts, ts...)
		ok = ok && k
	}
	for _, line := range strings.Split(strings.ReplaceAll(s, "\\\n", " "), "\n") {
		if strings.HasPrefix(line, "\t") {
			add(makeRecipe(line[1:]))
			continue
		}
		line = strings.TrimSpace(line)
		for _, p := range []string{"override ", "export ", "private "} {
			line = strings.TrimSpace(strings.TrimPrefix(line, p))
		}
		if m := makeAssignRe.FindStringSubmatchIndex(line); m != nil {
			name, op, value := line[m[2]:m[3]], line[m[4]:m[5]], strings.TrimSpace(line[m[1]:])
			add(makeCalls(value, depth))
			if op == "!=" {
				add(makeRecipe(value))
			}
			switch {
			case name == "SHELL" && op == "!=", name == ".SHELLFLAGS" && op == "!=":
				ok = false
			case name == "SHELL":
				add(makeRecipe(value))
			case name == ".SHELLFLAGS":
				if t, k := makeRecipe(value); k {
					add([]string{"sh " + t[0] + " :"}, true)
				} else {
					ok = false
				}
			}
			continue
		}
		first, _, _ := strings.Cut(line, " ")
		switch first {
		case "include", "-include", "sinclude", "define", "load", "-load":
			ok = false
			continue
		}
		head, recipe, hasRecipe := strings.Cut(line, ";")
		add(makeCalls(head, depth))
		if hasRecipe && strings.Contains(head, ":") {
			add(makeRecipe(recipe))
		}
	}
	return texts, ok
}

// makeRecipe returns a recipe or shell text as the shell gets it: $$ is
// $. Any other $ is a make reference the guard does not expand.
func makeRecipe(s string) ([]string, bool) {
	if strings.Contains(strings.ReplaceAll(s, "$$", ""), "$") {
		return nil, false
	}
	return []string{strings.ReplaceAll(s, "$$", "$")}, true
}

// makeCalls returns the texts of the $(shell TEXT) calls in a make value
// and reads the statements of its $(eval STATEMENT) calls.
func makeCalls(s string, depth int) ([]string, bool) {
	var texts []string
	ok := true
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		if s[i+1] == '$' {
			i++
			continue
		}
		open := s[i+1]
		if open != '(' && open != '{' {
			continue
		}
		close := byte(')')
		if open == '{' {
			close = '}'
		}
		n := i + 2
		for n < len(s) && (isAlnumByte(s[n]) || s[n] == '-' || s[n] == '_') {
			n++
		}
		name := s[i+2 : n]
		if (name != "shell" && name != "eval") || n >= len(s) || (s[n] != ' ' && s[n] != '\t') {
			continue // a reference or another function: its arguments are read on
		}
		end := tclClose(s, i+1, open, close)
		body := s[n+1 : min(end, len(s))]
		if t, k := makeRecipe(body); k {
			if name == "shell" {
				texts = append(texts, t...)
			} else {
				ts, k2 := makeStatements(t[0], depth+1)
				texts, ok = append(texts, ts...), ok && k2
			}
		} else {
			// The body holds make references: read its calls, and
			// the text itself is not known.
			ts, _ := makeCalls(body, depth+1)
			texts, ok = append(texts, ts...), false
		}
		i = end
	}
	return texts, ok
}

// cargoExecTexts reads a cargo watch -x value: a cargo command line.
func cargoExecTexts(ws []string) ([]string, bool) {
	return []string{"cargo " + ws[0]}, true
}

// nodemonValueOpts are the nodemon options that take the next word
// (nodemon/lib/cli/parse.js).
var nodemonValueOpts = map[string]bool{
	"--config": true, "-w": true, "--watch": true, "-i": true, "--ignore": true, "-d": true, "--delay": true,
	"-e": true, "--ext": true, "-s": true, "--signal": true, "--cwd": true, "-P": true, "--polling-interval": true,
}

// nodemonTexts reads a nodemon call (argv[1:]): nodemon runs `sh -c
// "EXEC SCRIPT ARGS"`, EXEC from --exec (node by default), and passes the
// words it does not know to that text (nodemon/lib/monitor/run.js).
func nodemonTexts(ws []string) ([]string, bool) {
	exec := "node"
	var own []string
	for k := 0; k < len(ws); k++ {
		w := ws[k]
		switch {
		case w == "--":
			own = append(own, ws[k+1:]...)
			k = len(ws)
		case (w == "-x" || w == "--exec") && k+1 < len(ws):
			exec = ws[k+1]
			k++
		case nodemonValueOpts[w]:
			k++
		case strings.HasPrefix(w, "-") && len(w) > 1 && !strings.Contains(w, wrapperMark):
			if !slices.Contains([]string{"-C", "--on-change-only", "-I", "--no-stdin", "-L", "--legacy-watch", "-q", "--quiet",
				"-V", "--verbose", "-v", "--version", "-h", "--help", "--spawn", "--dump", "--exitcrash", "--no-colors",
				"--no-colours", "--no-update-notifier", "--js"}, w) {
				own = append(own, w)
			}
		default:
			own = append(own, w)
		}
	}
	return []string{strings.TrimSpace(exec + " " + strings.Join(own, " "))}, true
}

// tmuxCmd is the grammar of a tmux command that runs a shell text or a
// tmux command string (tmux list-commands, tmux 3.8).
type tmuxCmd struct {
	flags, vals string
	kind        tmuxKind
}

type tmuxKind int

const (
	tmuxShell   tmuxKind = iota // [shell-command [argument ...]]
	tmuxPipe                    // [shell-command]
	tmuxIf                      // shell-command command [command]
	tmuxKeys                    // [key ...]
	tmuxBind                    // key [command [argument ...]]
	tmuxStrings                 // every argument may be a command string
	tmuxSetHook                 // [hook] [command]
	tmuxSet                     // option [value]
)

var tmuxCmds = map[string]tmuxCmd{
	"new-session":       {"AdDEPX", "cefFnstxy", tmuxShell},
	"new-window":        {"abdEkPS", "ceFnt", tmuxShell},
	"new-pane":          {"AbCDefhIkKLMOPvWZ", "BceFlmpsSRTxyXYt", tmuxShell},
	"split-window":      {"bdefhIklPvWZ", "BceFlmpsSRTt", tmuxShell},
	"respawn-pane":      {"Ek", "cet", tmuxShell},
	"respawn-window":    {"Ek", "cet", tmuxShell},
	"run-shell":         {"bCE", "cdt", tmuxShell},
	"display-popup":     {"BCEkN", "bcdehsStTwxy", tmuxShell},
	"pipe-pane":         {"IOo", "t", tmuxPipe},
	"if-shell":          {"bF", "t", tmuxIf},
	"send-keys":         {"FHKlMRX", "cNt", tmuxKeys},
	"bind-key":          {"nr", "TN", tmuxBind},
	"confirm-before":    {"by", "cpt", tmuxStrings},
	"command-prompt":    {"1CbeFiklNP", "IptT", tmuxStrings},
	"display-menu":      {"MO", "bcCHsStTxy", tmuxStrings},
	"set-hook":          {"agpERTuw", "Bt", tmuxSetHook},
	"set-option":        {"aFgopqsuUw", "t", tmuxSet},
	"set-window-option": {"aFgoqu", "t", tmuxSet},
}

// tmuxAliases are the aliases of the tmux commands in tmuxCmds.
var tmuxAliases = map[string]string{
	"new": "new-session", "neww": "new-window", "newp": "new-pane", "splitw": "split-window",
	"respawnp": "respawn-pane", "respawnw": "respawn-window", "run": "run-shell", "popup": "display-popup",
	"pipep": "pipe-pane", "if": "if-shell", "send": "send-keys", "bind": "bind-key", "confirm": "confirm-before",
	"menu": "display-menu", "set": "set-option", "setw": "set-window-option",
}

// tmuxNames are the names of all tmux commands: tmux runs the one a word
// is a unique prefix of.
var tmuxNames = strings.Fields(`attach-session bind-key break-pane capture-pane choose-buffer choose-client
choose-tree clear-history clear-prompt-history clock-mode command-prompt confirm-before copy-mode
customize-mode delete-buffer detach-client display-menu display-message display-popup display-panes
find-window has-session if-shell join-pane kill-pane kill-server kill-session kill-window last-pane
last-window link-window list-buffers list-clients list-commands list-keys list-panes list-sessions
list-windows load-buffer lock-client lock-server lock-session move-pane move-window new-pane new-session
new-window next-layout next-window paste-buffer pipe-pane previous-layout previous-window refresh-client
rename-session rename-window resize-pane resize-window respawn-pane respawn-window rotate-window run-shell
save-buffer select-layout select-pane select-window send-keys send-prefix server-access set-buffer
set-environment set-hook set-option set-window-option show-buffer show-environment show-hooks
show-messages show-options show-prompt-history show-window-options source-file split-window start-server
suspend-client swap-pane swap-window switch-client switch-mode unbind-key unlink-window wait-for`)

// tmuxCommandName returns the tmux command a word names: an alias, a
// name, or the one name it is a prefix of.
func tmuxCommandName(w string) string {
	if n, ok := tmuxAliases[w]; ok {
		return n
	}
	found := ""
	for _, n := range tmuxNames {
		if n == w {
			return n
		}
		if strings.HasPrefix(n, w) {
			if found != "" {
				return ""
			}
			found = n
		}
	}
	return found
}

// tmuxArgvTexts reads the commands of a tmux call (the words after its
// options). A word ";" or a word that ends in an unescaped ";" ends a
// command.
func tmuxArgvTexts(ws []string) ([]string, bool) {
	return tmuxCommands(ws, 0)
}

func tmuxCommands(ws []string, depth int) ([]string, bool) {
	if depth > 8 {
		return nil, false
	}
	var texts []string
	ok := true
	var cmd []string
	flush := func() {
		ts, k := tmuxCommand(cmd, depth)
		texts, ok, cmd = append(texts, ts...), ok && k, nil
	}
	for _, w := range ws {
		switch {
		case w == ";":
			flush()
		case strings.HasSuffix(w, ";") && !strings.HasSuffix(w, `\;`):
			cmd = append(cmd, w[:len(w)-1])
			flush()
		default:
			cmd = append(cmd, w)
		}
	}
	flush()
	return texts, ok
}

// tmuxCommand reads one tmux command: its words with the command name
// first.
func tmuxCommand(ws []string, depth int) ([]string, bool) {
	if len(ws) == 0 {
		return nil, true
	}
	var texts []string
	ok := true
	// A format runs the shell command of each #(…) in it.
	for _, w := range ws {
		ts, k := tmuxFormatTexts(w)
		texts, ok = append(texts, ts...), ok && k
	}
	if strings.Contains(ws[0], wrapperMark) {
		return texts, false
	}
	spec, known := tmuxCmds[tmuxCommandName(ws[0])]
	if !known {
		return texts, ok
	}
	// Options: getopt with spec's letters, up to the first other word.
	set := map[byte]bool{}
	j := 1
	for j < len(ws) && len(ws[j]) > 1 && ws[j][0] == '-' {
		if ws[j] == "--" {
			j++
			break
		}
		a := ws[j]
		j++
		for k := 1; k < len(a); k++ {
			set[a[k]] = true
			if strings.IndexByte(spec.vals, a[k]) >= 0 {
				if k+1 == len(a) {
					j++
				}
				break
			}
		}
	}
	args := ws[min(j, len(ws)):]
	add := func(ts []string, k bool) {
		texts, ok = append(texts, ts...), ok && k
	}
	str := func(s string) {
		add(tmuxStringTexts(s, depth+1))
	}
	switch spec.kind {
	case tmuxShell:
		switch {
		case len(args) == 0:
		case set['C'] && spec.flags == tmuxCmds["run-shell"].flags:
			for _, a := range args {
				str(a)
			}
		case len(args) == 1:
			add([]string{args[0]}, true)
		case strings.Contains(args[0], wrapperMark):
			ok = false
		default:
			quoted := make([]string, len(args))
			for k, a := range args {
				quoted[k] = shellQuoteWord(a)
			}
			add([]string{strings.Join(quoted, " ")}, true)
		}
	case tmuxPipe:
		if len(args) > 0 {
			add([]string{args[0]}, true)
		}
	case tmuxIf:
		if len(args) > 0 && !set['F'] {
			add([]string{args[0]}, true)
		}
		for _, a := range args[min(1, len(args)):] {
			str(a)
		}
	case tmuxKeys:
		switch {
		case set['X'] || len(args) == 0:
		case set['H']:
			ok = false
		default:
			add(tmuxKeysText(args, set['l']))
		}
	case tmuxBind:
		if len(args) > 1 {
			add(tmuxCommand(args[1:], depth+1))
		}
	case tmuxStrings:
		for _, a := range args {
			str(a)
		}
	case tmuxSetHook:
		if len(args) > 1 {
			str(args[1])
		}
	case tmuxSet:
		if len(args) > 1 {
			switch name := args[0]; {
			case strings.Contains(name, wrapperMark):
				ok = false
			case name == "default-command" || name == "default-shell":
				add([]string{args[1]}, true)
			case tmuxHookRe.MatchString(name):
				str(args[1])
			}
		}
	}
	return texts, ok
}

// tmuxHookRe matches the names of tmux hooks, which set-option can set.
var tmuxHookRe = lazyRegexp(`^(after|alert|client|command|pane|session|window)-[a-z-]+(\[\d*\])?$`)

// tmuxFormatTexts returns the shell commands of the #(…) jobs in a tmux
// format.
func tmuxFormatTexts(w string) ([]string, bool) {
	var texts []string
	for i := strings.Index(w, "#("); i >= 0; {
		end := tclClose(w, i+1, '(', ')')
		texts = append(texts, w[i+2:min(end, len(w))])
		k := strings.Index(w[min(end, len(w)):], "#(")
		if k < 0 {
			break
		}
		i = end + k
	}
	return texts, true
}

// tmuxKeyNames are the tmux key names other than single characters
// (key-string.c), lower case.
var tmuxKeyNames = map[string]bool{
	"f1": true, "f2": true, "f3": true, "f4": true, "f5": true, "f6": true, "f7": true, "f8": true, "f9": true,
	"f10": true, "f11": true, "f12": true, "ic": true, "insert": true, "dc": true, "delete": true, "home": true,
	"end": true, "npage": true, "pagedown": true, "pgdn": true, "ppage": true, "pageup": true, "pgup": true,
	"btab": true, "space": true, "bspace": true, "enter": true, "escape": true, "tab": true, "up": true,
	"down": true, "left": true, "right": true, "kpenter": true, "any": true,
}

// tmuxKeysText returns the text send-keys types: literal words as they
// are, Enter as a new line, Space and Tab as a space, C-c as the end of a
// line it discards. Any other key may edit the typed text (BSpace, C-u,
// Up), so the guard cannot tell the text.
func tmuxKeysText(keys []string, literal bool) ([]string, bool) {
	var b strings.Builder
	for _, k := range keys {
		if literal {
			b.WriteString(k)
			continue
		}
		base, mods := k, ""
		for len(base) > 2 && base[1] == '-' && strings.IndexByte("CMS", base[0]) >= 0 {
			mods += base[:1]
			base = base[2:]
		}
		if len(base) == 2 && base[0] == '^' {
			mods += "C"
			base = base[1:]
		}
		lower := strings.ToLower(base)
		switch {
		case mods == "" && len(base) == 1:
			b.WriteString(base)
		case mods == "" && (lower == "enter" || lower == "kpenter"):
			b.WriteByte('\n')
		case mods == "C" && (lower == "m" || lower == "j" || lower == "c" || lower == "l"):
			b.WriteByte('\n')
		case mods == "" && (lower == "space" || lower == "tab"):
			b.WriteByte(' ')
		case mods != "" || tmuxKeyNames[lower]:
			return []string{b.String()}, false
		default:
			b.WriteString(k)
		}
	}
	return []string{b.String()}, true
}

// tmuxStringTexts reads a tmux command string (if-shell COMMAND,
// confirm-before COMMAND, set-hook HOOK COMMAND): tmux's configuration
// syntax, with quotes, backslash escapes, ";" and braces between
// commands, and $NAME expansions the guard cannot read.
func tmuxStringTexts(s string, depth int) ([]string, bool) {
	words, ok := tmuxLex(s)
	texts, k := tmuxCommands(words, depth)
	return texts, ok && k
}

// tmuxLex splits a tmux command string into words; ";" and the braces of
// a command block become ";" words.
func tmuxLex(s string) ([]string, bool) {
	var words []string
	var b strings.Builder
	in, ok := false, true
	flush := func() {
		if in {
			words = append(words, b.String())
		}
		b.Reset()
		in = false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			flush()
		case c == '\n' || c == ';' && !in || (c == '{' || c == '}') && !in:
			flush()
			words = append(words, ";")
		case c == '#' && !in && (i+1 >= len(s) || s[i+1] != '{' && s[i+1] != '('):
			for i < len(s) && s[i] != '\n' {
				i++
			}
			flush()
			words = append(words, ";")
		case c == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
			in = true
		case c == '\'':
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				return words, false
			}
			b.WriteString(s[i+1 : i+1+end])
			i += end + 1
			in = true
		case c == '"':
			i++
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				} else if s[i] == '$' {
					b.WriteString(wrapperMark)
				}
				b.WriteByte(s[i])
				i++
			}
			if i >= len(s) {
				return words, false
			}
			in = true
		case c == '$' || c == '~' && !in:
			b.WriteString(wrapperMark)
			b.WriteByte(c)
			in = true
		default:
			b.WriteByte(c)
			in = true
		}
	}
	flush()
	return words, ok
}

// tmuxRest is the rest reader of the tmux wrapper.
func tmuxRest(argv []string, j int) []wrapperText {
	return []wrapperText{{i: j, n: len(argv) - j, read: tmuxArgvTexts}}
}

// nodemonRest is the rest reader of the nodemon wrapper: the whole call.
func nodemonRest(argv []string, j int) []wrapperText {
	return []wrapperText{{i: 1, n: len(argv) - 1, read: nodemonTexts, opt: "--exec"}}
}

// Readers of program texts and option values that run commands: tar
// --checkpoint-action, the awk and sed program languages, vim Ex commands,
// less + commands, Emacs Lisp and Guile forms, Lua code, socat addresses,
// parallel arguments, xdotool exec, xonsh and PowerShell texts. Each finds
// the literal shell call; a call whose command is not a literal, code that
// runs code it builds (eval), and an expansion the guard cannot read where
// it may be code make the text unread.

// codeReaders are programs that read commands from the data piped to them,
// besides the shells and interpreters the guard knows.
var codeReaders = map[string]bool{"lua": true, "luajit": true, "guile": true, "xonsh": true, "pwsh": true,
	"powershell": true, "tclsh": true, "wish": true, "expect": true, "csh": true, "tcsh": true, "yash": true,
	"elvish": true, "nu": true, "irb": true, "osascript": true}

// feedsCode reports whether the command text starts a program that reads
// commands from its input (awk print | "sh", socat TCP:H:P EXEC:sh): the
// guard cannot read what that input holds.
func feedsCode(text string) bool {
	ws := gitSplitCmdline(text)
	for len(ws) > 0 {
		v := ws[0].value
		if strings.IndexByte(v, '=') <= 0 && !strings.HasPrefix(v, "-") &&
			!slices.Contains([]string{"env", "exec", "command", "nohup", "sudo"}, filepath.Base(v)) {
			break
		}
		ws = ws[1:]
	}
	if len(ws) == 0 {
		return false
	}
	p := ws[0].value
	if strings.Contains(p, wrapperMark) {
		return true
	}
	p = filepath.Base(p)
	return guardShells[p] || guardInterpreters[p] || isShellInterpreter(p) || codeReaders[p]
}

// unreadTexts reads a value whose commands the guard cannot read (vim
// --remote-send KEYS, pwsh -Command - on standard input).
func unreadTexts([]string) ([]string, bool) { return nil, false }

// tarCheckpointTexts reads a tar --checkpoint-action value: exec=COMMAND
// runs COMMAND with /bin/sh (tar(1)); the other actions run nothing.
func tarCheckpointTexts(ws []string) ([]string, bool) {
	act, cmd, _ := strings.Cut(ws[0], "=")
	switch {
	case strings.Contains(act, wrapperMark):
		return nil, false
	case act == "exec":
		return []string{cmd}, true
	}
	return nil, true
}

// awkTok is a token of an awk program: kind 's' a string (val is its
// value), 'r' a regular expression, 'w' a name, 'n' a number, 'p'
// punctuation, 0 an expansion the guard cannot read.
type awkTok struct {
	kind byte
	val  string
}

// awkKeywords are the awk names after which a slash starts a regular
// expression.
var awkKeywords = map[string]bool{"print": true, "printf": true, "return": true, "in": true, "getline": true,
	"if": true, "while": true, "for": true, "do": true, "else": true, "case": true}

var awkOps = []string{"||", "|&", "&&", "==", "!=", "<=", ">=", "++", "--", "+=", "-=", "*=", "/=", "%=", "^=", ">>", "**"}

// awkTokens splits an awk program into tokens. With regex a slash where an
// operand may start begins a regular expression; without it every slash is
// division, so that a call a wrong guess hides in a regular expression is
// still read.
func awkTokens(s string, regex bool) []awkTok {
	var toks []awkTok
	operand := func() bool {
		if len(toks) == 0 {
			return false
		}
		switch t := toks[len(toks)-1]; t.kind {
		case 's', 'r', 'n':
			return true
		case 'w':
			return !awkKeywords[t.val]
		case 'p':
			return t.val == ")" || t.val == "]"
		}
		return false
	}
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && s[i+1] == '\n':
			i += 2
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '\n' || c == ';':
			toks = append(toks, awkTok{'p', ";"})
			i++
		case c == '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == '"':
			v, n := awkString(s[i:])
			toks = append(toks, awkTok{'s', v})
			i += n
		case c == '/' && regex && !operand():
			j := i + 1
			for br := false; j < len(s) && s[j] != '\n' && (br || s[j] != '/'); j++ {
				switch s[j] {
				case '\\':
					j++
				case '[':
					br = true
				case ']':
					br = false
				}
			}
			toks = append(toks, awkTok{'r', s[i:min(j+1, len(s))]})
			i = j + 1
		case c == '_' || c == '@' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			j := i + 1
			for j < len(s) && (s[j] == '_' || isAlnumByte(s[j]) || s[j] == ':' && j+1 < len(s) && s[j+1] == ':') {
				if s[j] == ':' {
					j++
				}
				j++
			}
			toks = append(toks, awkTok{'w', s[i:j]})
			i = j
		case c >= '0' && c <= '9' || c == '.' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9':
			j := i + 1
			for j < len(s) && (isAlnumByte(s[j]) || s[j] == '.') {
				j++
			}
			toks = append(toks, awkTok{'n', s[i:j]})
			i = j
		case c == shellUnresolvedMark:
			toks = append(toks, awkTok{0, ""})
			i++
		default:
			n := 1
			if i+1 < len(s) && slices.Contains(awkOps, s[i:i+2]) {
				n = 2
			}
			toks = append(toks, awkTok{'p', s[i : i+n]})
			i += n
		}
	}
	return toks
}

// hexDigit returns the value of the hexadecimal digit c, or -1.
func hexDigit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// awkString reads the awk string at the start of s (s[0] is '"') and
// returns its value and length, with the escapes gawk reads.
func awkString(s string) (string, int) {
	var b strings.Builder
	i := 1
	for i < len(s) && s[i] != '"' && s[i] != '\n' {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			i++
			continue
		}
		i++
		switch c := s[i]; {
		case c >= '0' && c <= '7':
			v := 0
			for k := 0; k < 3 && i < len(s) && s[i] >= '0' && s[i] <= '7'; k++ {
				v = v*8 + int(s[i]-'0')
				i++
			}
			b.WriteByte(byte(v))
			continue
		case c == 'x' && i+1 < len(s) && hexDigit(s[i+1]) >= 0:
			v := 0
			i++
			for k := 0; k < 2 && i < len(s) && hexDigit(s[i]) >= 0; k++ {
				v = v*16 + hexDigit(s[i])
				i++
			}
			b.WriteByte(byte(v))
			continue
		case c == '\n':
		case strings.IndexByte("ntrabfv", c) >= 0:
			b.WriteByte("\n\t\r\a\b\f\v"[strings.IndexByte("ntrabfv", c)])
		default:
			b.WriteByte(c)
		}
		i++
	}
	return b.String(), min(i+1, len(s))
}

// awkScan reads awk tokens for the commands they run: system(CMD),
// print … | CMD and |& CMD, CMD | getline and CMD |& getline. CMD must be
// one string; anything else, an indirect call (@f(), which may call
// system) and an expansion the guard cannot read outside a string make it
// unread. Without strict only the calls are read: what looks like a pipe
// of print to an expression may be a regular expression the tokens took
// for division.
func awkScan(toks []awkTok, strict bool) (texts []string, ok bool) {
	ok = true
	at := func(k int) awkTok {
		if k >= 0 && k < len(toks) {
			return toks[k]
		}
		return awkTok{'p', ";"}
	}
	operand := func(t awkTok) bool {
		return t.kind == 's' || t.kind == 'n' || t.kind == 'r' || t.kind == 'w' && !awkKeywords[t.val] ||
			t.kind == 'p' && (t.val == ")" || t.val == "]")
	}
	end := func(t awkTok) bool { return t.kind == 'p' && (t.val == ";" || t.val == "}" || t.val == ")") }
	for k, t := range toks {
		switch {
		case t.kind == 0:
			ok = ok && !strict
		case t.kind == 'w' && t.val[0] == '@':
			switch t.val {
			case "@include", "@load", "@namespace", "@nsinclude":
			default:
				ok = false
			}
		case t.kind == 'w' && t.val[strings.LastIndex(t.val, ":")+1:] == "system":
			if a := at(k + 2); at(k+1).val == "(" && a.kind == 's' && at(k+3).val == ")" {
				texts = append(texts, a.val)
			} else {
				ok = false
			}
		case t.kind == 'p' && (t.val == "|" || t.val == "|&"):
			if n := at(k + 1); n.kind == 'w' && n.val == "getline" {
				if p := at(k - 1); p.kind == 's' && !operand(at(k-2)) {
					texts = append(texts, p.val)
				} else {
					ok = false
				}
				continue
			}
			switch n := at(k + 1); {
			case n.kind == 's' && end(at(k+2)):
				texts = append(texts, n.val)
				ok = ok && !feedsCode(n.val)
			case strict || n.kind == 's':
				ok = false
			}
		}
	}
	return texts, ok
}

// awkTexts reads an awk program (awk PROGRAM, gawk -e TEXT).
func awkTexts(ws []string) ([]string, bool) {
	s := strings.Join(ws, "\n")
	texts, ok := awkScan(awkTokens(s, true), true)
	more, ok2 := awkScan(awkTokens(s, false), false)
	for _, m := range more {
		if !slices.Contains(texts, m) {
			texts = append(texts, m)
		}
	}
	return texts, ok && ok2
}

// sedTexts reads a sed script (sed SCRIPT, -e SCRIPT) for the commands it
// runs, as GNU sed 4.10 parses it (compile.c): e COMMAND runs COMMAND, and
// a bare e and the e flag of s run what the input holds. A script the
// reader cannot parse is unread. An expansion the guard cannot read counts
// as data where sed reads data: an address ("${N}d", "${a},${b}p"), a
// regex, a replacement, a file name, a label or a/i/c text, as it does in
// a word of sh -c "echo $V". Where sed reads a command, the flags of s or
// the text of e, it is unread, since it may run one.
func sedTexts(ws []string) ([]string, bool) {
	s := strings.Join(ws, "\n")
	mark := wrapperMark[0]
	var texts []string
	upTo := func(i int, stop string) int {
		for i < len(s) && strings.IndexByte(stop, s[i]) < 0 {
			i++
		}
		return i
	}
	spaces := func(i int) int {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		return i
	}
	// ended reports whether the command ends at s[i]: GNU sed allows
	// blanks, then a ;, a line break, a } or a # (read_end_of_cmd), and
	// refuses anything else ("p e CMD" is an error).
	ended := func(i int) bool {
		i = spaces(i)
		return i >= len(s) || strings.IndexByte(";\n}#", s[i]) >= 0
	}
	i := 0
	for {
		for i < len(s) && strings.IndexByte(" \t\n;", s[i]) >= 0 {
			i++
		}
		if i >= len(s) {
			return texts, true
		}
		if s[i] == '#' {
			i = upTo(i, "\n")
			continue
		}
		var ok bool
		if i, ok = sedAddress(s, i); !ok {
			return texts, false
		}
		if i < len(s) && s[i] == ',' {
			i = spaces(i + 1)
			if i < len(s) && (s[i] == '+' || s[i] == '~') {
				i++
			}
			if i, ok = sedAddress(s, i); !ok {
				return texts, false
			}
		}
		i = spaces(i)
		for i < len(s) && s[i] == '!' {
			i = spaces(i + 1)
		}
		if i >= len(s) {
			return texts, false
		}
		c := s[i]
		i++
		switch c {
		case '{':
			continue // a command may follow at once: 1{e CMD
		case '}', '=', 'd', 'D', 'g', 'G', 'h', 'H', 'n', 'N', 'p', 'P', 'x', 'z', 'F':
		case 'l', 'L', 'q', 'Q':
			i = spaces(i)
			for i < len(s) && s[i] >= '0' && s[i] <= '9' {
				i++
			}
		case ':', 'b', 't', 'T', 'v':
			// The label ends at a blank or a ;: in "t a e CMD" e runs CMD.
			i = upTo(spaces(i), " \t\n;")
			continue
		case 'a', 'i', 'c':
			for i < len(s) && s[i] != '\n' {
				if s[i] == '\\' {
					i++
				}
				i++
			}
			continue
		case 'r', 'R', 'w', 'W':
			i = upTo(i, "\n")
			continue
		case 'e':
			j := upTo(i, "\n")
			cmd := strings.TrimSpace(s[i:j])
			if cmd == "" || strings.IndexByte(cmd, mark) >= 0 {
				return texts, false // runs the pattern space, or text it cannot read
			}
			texts = append(texts, cmd)
			i = j
			continue
		case 's', 'y':
			if i >= len(s) || s[i] == '\\' || s[i] == '\n' || s[i] == mark {
				return texts, false
			}
			d := s[i]
			if i, ok = sedPartEnd(s, i+1, d, c == 's'); !ok {
				return texts, false
			}
			if i, ok = sedPartEnd(s, i, d, false); !ok {
				return texts, false
			}
			if c == 's' {
				for i < len(s) && strings.IndexByte("gpiImMe0123456789", s[i]) >= 0 {
					if s[i] == 'e' {
						return texts, false // runs the pattern space
					}
					i++
				}
				if i < len(s) && s[i] == 'w' {
					i = upTo(i, "\n")
					continue
				}
			}
		default:
			return texts, false
		}
		if !ended(i) {
			return texts, false
		}
	}
}

// sedAddress skips the sed address at s[i:], if there is one: a line
// number, first~step, $, /REGEX/ or \cREGEXc with I and M flags. An
// expansion the guard cannot read where a line number goes reads as one;
// the command after it is read as usual.
func sedAddress(s string, i int) (int, bool) {
	switch {
	case i >= len(s):
	case s[i] == '$':
		i++
	case s[i] >= '0' && s[i] <= '9' || s[i] == wrapperMark[0]:
		for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '~' || s[i] == wrapperMark[0]) {
			i++
		}
	case s[i] == '/' || s[i] == '\\':
		d := s[i]
		if d == '\\' {
			if i+1 >= len(s) || s[i+1] == '\n' || s[i+1] == wrapperMark[0] {
				return i, false
			}
			i++
			d = s[i]
		}
		var ok bool
		if i, ok = sedPartEnd(s, i+1, d, true); !ok {
			return i, false
		}
		for i < len(s) && (s[i] == 'I' || s[i] == 'M') {
			i++
		}
	}
	return i, true
}

// sedPartEnd returns the index after a delimited part of a sed script that
// starts at s[i] and ends at the delimiter d: a regex address, or the
// pattern (regex) or replacement of s and the parts of y. It reads the part
// as GNU sed 4.10 does (compile.c match_slash): a backslash takes the next
// character; in a regex \cX takes X even when X is d ('/\c//w FILE' writes
// FILE), and d does not end it inside a bracket expression (sedBracketEnd):
// in '/[/c]/ e CMD' the regex is [/c] and e runs CMD. It returns false when
// the part does not close on its line, or when a regex is delimited by [.
func sedPartEnd(s string, i int, d byte, regex bool) (int, bool) {
	if regex && d == '[' {
		return i, false
	}
	for i < len(s) {
		switch c := s[i]; {
		case c == '\\':
			if regex && i+1 < len(s) && s[i+1] == 'c' {
				if i+2 >= len(s) || s[i+2] == '\\' {
					return i, false // GNU sed refuses \c\
				}
				i += 3
				continue
			}
			i += 2
		case c == '\n':
			return i, false
		case regex && c == '[':
			j, ok := sedBracketEnd(s, i)
			if !ok {
				return i, false
			}
			i = j
		case c == d:
			return i + 1, true
		default:
			i++
		}
	}
	return i, false
}

// vimCmd is an Ex command the vim reader knows: min is the length of its
// shortest abbreviation, kind what its argument is: 'f' files or words
// that run nothing, 'e' files with +CMD, 'r' :read (!CMD), 'w' :write
// (!CMD), 'g' :global, 'n' :normal keys, 'x' an expression, 's' :set, 'l'
// Lua code, 't' :terminal, 'k' :make and :grep, 'm' a modifier whose
// argument is a command, 'S' :substitute, 'u' code the reader cannot read.
type vimCmd struct {
	min  int
	kind byte
}

var vimCmds = map[string]vimCmd{
	"read": {1, 'r'}, "write": {1, 'w'}, "wq": {2, 'f'}, "wall": {2, 'f'}, "wqall": {3, 'f'}, "xit": {1, 'f'},
	"exit": {3, 'f'}, "xall": {2, 'f'}, "quit": {1, 'f'}, "qall": {2, 'f'}, "quitall": {5, 'f'}, "update": {2, 'f'},
	"saveas": {3, 'e'}, "global": {1, 'g'}, "vglobal": {1, 'g'}, "normal": {4, 'n'}, "execute": {3, 'u'},
	"call": {3, 'x'}, "let": {3, 'x'}, "unlet": {3, 'f'}, "echo": {2, 'x'}, "echon": {5, 'x'}, "echomsg": {5, 'x'},
	"echoerr": {5, 'x'}, "eval": {2, 'x'}, "if": {2, 'x'}, "elseif": {5, 'x'}, "else": {2, 'f'}, "endif": {2, 'f'},
	"while": {2, 'x'}, "endwhile": {4, 'f'}, "for": {3, 'x'}, "endfor": {5, 'f'}, "return": {4, 'x'},
	"set": {2, 's'}, "setlocal": {4, 's'}, "setglobal": {4, 's'}, "lua": {3, 'l'}, "terminal": {3, 't'},
	"make": {3, 'k'}, "lmake": {4, 'k'}, "grep": {2, 'k'}, "lgrep": {3, 'k'}, "grepadd": {5, 'k'},
	"lgrepadd": {6, 'k'}, "vimgrep": {3, 'f'}, "substitute": {1, 'S'}, "edit": {1, 'e'}, "view": {3, 'e'},
	"split": {2, 'e'}, "vsplit": {2, 'e'}, "new": {3, 'e'}, "vnew": {3, 'e'}, "tabedit": {4, 'e'},
	"tabnew": {6, 'e'}, "find": {3, 'e'}, "sfind": {2, 'e'}, "badd": {3, 'e'}, "args": {2, 'e'},
	"argadd": {4, 'e'}, "next": {1, 'e'}, "source": {2, 'f'}, "runtime": {2, 'f'}, "packadd": {2, 'f'},
	"silent": {3, 'm'}, "unsilent": {3, 'm'}, "windo": {5, 'm'}, "bufdo": {5, 'm'}, "tabdo": {4, 'm'},
	"argdo": {5, 'm'}, "cdo": {3, 'm'}, "cfdo": {4, 'm'}, "ldo": {3, 'm'}, "lfdo": {4, 'm'}, "noautocmd": {3, 'm'},
	"keepjumps": {5, 'm'}, "keepmarks": {3, 'm'}, "keepalt": {5, 'm'}, "keeppatterns": {5, 'm'},
	"lockmarks": {3, 'm'}, "sandbox": {3, 'm'}, "vertical": {4, 'm'}, "topleft": {2, 'm'}, "botright": {2, 'm'},
	"aboveleft": {3, 'm'}, "belowright": {3, 'm'}, "leftabove": {5, 'm'}, "rightbelow": {6, 'm'}, "tab": {3, 'm'},
	"hide": {3, 'm'}, "confirm": {4, 'm'}, "browse": {3, 'm'}, "verbose": {4, 'm'}, "legacy": {3, 'm'},
	"vim9cmd": {4, 'm'}, "horizontal": {3, 'm'}, "noswapfile": {3, 'm'}, "nohlsearch": {3, 'f'},
	"syntax": {2, 'f'}, "filetype": {5, 'f'}, "colorscheme": {4, 'f'}, "highlight": {2, 'f'}, "redraw": {4, 'f'},
	"retab": {3, 'f'}, "sort": {3, 'f'}, "undo": {1, 'f'}, "redo": {3, 'f'}, "wincmd": {4, 'f'}, "only": {2, 'f'},
	"close": {3, 'f'}, "bnext": {2, 'f'}, "bprevious": {2, 'f'}, "buffer": {1, 'f'}, "bdelete": {2, 'f'},
	"startinsert": {4, 'f'}, "stopinsert": {5, 'f'}, "join": {1, 'f'}, "delete": {1, 'f'}, "yank": {1, 'f'},
	"put": {2, 'f'}, "copy": {2, 'f'}, "move": {1, 'f'}, "mark": {2, 'f'}, "print": {1, 'f'}, "number": {2, 'f'},
	"list": {1, 'f'}, "left": {2, 'f'}, "right": {2, 'f'}, "center": {2, 'f'}, "file": {1, 'f'}, "cd": {2, 'f'},
	"lcd": {2, 'f'}, "tcd": {2, 'f'}, "pwd": {2, 'f'}, "diffupdate": {3, 'f'}, "diffthis": {5, 'f'},
	"diffoff": {5, 'f'}, "diffget": {5, 'f'}, "diffput": {5, 'f'}, "help": {1, 'f'}, "messages": {3, 'f'},
	"version": {2, 'f'}, "helptags": {5, 'f'}, "checktime": {6, 'f'}, "echohl": {5, 'f'}, "try": {3, 'f'},
	"endtry": {4, 'f'}, "catch": {3, 'f'}, "finally": {4, 'f'}, "tabnext": {4, 'f'}, "tabclose": {4, 'f'},
	"tabonly": {4, 'f'},
}

// vimCmdOpts are the vim options whose value is a command, an expression
// or a library that runs (:set makeprg=CMD, then :make).
var vimCmdOpts = map[string]bool{
	"shell": true, "sh": true, "shellcmdflag": true, "shcf": true, "shellpipe": true, "sp": true,
	"shellredir": true, "srr": true, "shellquote": true, "shq": true, "shellxquote": true, "sxq": true,
	"shellxescape": true, "sxe": true, "makeprg": true, "mp": true, "grepprg": true, "gp": true,
	"keywordprg": true, "kp": true, "equalprg": true, "ep": true, "formatprg": true, "fp": true,
	"diffexpr": true, "dex": true, "patchexpr": true, "pex": true, "charconvert": true, "ccv": true,
	"printexpr": true, "pexpr": true, "formatexpr": true, "fex": true, "indentexpr": true, "inde": true,
	"includeexpr": true, "inex": true, "foldexpr": true, "fde": true, "foldtext": true, "fdt": true,
	"statusline": true, "stl": true, "tabline": true, "tal": true, "titlestring": true, "rulerformat": true,
	"ruf": true, "iconstring": true, "guitablabel": true, "gtl": true, "completefunc": true, "cfu": true,
	"omnifunc": true, "ofu": true, "operatorfunc": true, "opfunc": true, "tagfunc": true, "tfu": true,
	"thesaurusfunc": true, "tsrfu": true, "findfunc": true, "ffu": true, "quickfixtextfunc": true, "qftf": true,
	"balloonexpr": true, "bexpr": true, "imactivatefunc": true, "imaf": true, "imstatusfunc": true, "imsf": true,
	"exrc": true, "ex": true, "cscopeprg": true, "csprg": true, "luadll": true, "perldll": true,
	"pythondll": true, "pythonthreedll": true, "rubydll": true, "tcldll": true, "mzschemedll": true,
	"spellfile": false, "modelineexpr": true, "mle": true,
}

// vimSinkFuncs are the vim functions that run their first argument, a
// shell command; vimDynamicFuncs run code or keys the reader cannot read.
var vimSinkFuncs = map[string]bool{"system": true, "systemlist": true, "jobstart": true, "job_start": true,
	"termopen": true, "term_start": true}

var vimDynamicFuncs = map[string]bool{"execute": true, "eval": true, "luaeval": true, "py3eval": true,
	"pyeval": true, "pyxeval": true, "perleval": true, "rubyeval": true, "libcall": true, "libcallnr": true,
	"call": true, "funcref": true, "function": true, "feedkeys": true, "remote_send": true, "remote_expr": true,
	"rpcnotify": true, "rpcrequest": true, "chansend": true, "ch_sendraw": true, "ch_sendexpr": true,
	"ch_evalraw": true, "ch_evalexpr": true, "win_execute": true, "timer_start": true, "mapset": true,
	"term_sendkeys": true, "jobsend": true, "setbufvar": true, "setwinvar": true, "settabwinvar": true,
	"dictwatcheradd": true, "listener_add": true, "autocmd_add": true}

// vimReader reads vim Ex commands and expressions.
type vimReader struct {
	texts []string
	ok    bool
}

// vimExTexts reads Ex commands (vim -c CMD, --cmd CMD, +CMD) for the shell
// texts they run: :!CMD and a range filter, :read !CMD, :write !CMD,
// :terminal, :make and :grep, system() and the job functions in an
// expression, and the commands :global, :silent and the other modifiers
// run. A command the reader does not know, a mapping, :normal keys that
// may run commands, :execute and the Python, Perl and other script
// commands make it unread.
func vimExTexts(ws []string) ([]string, bool) {
	r := vimReader{ok: true}
	for _, w := range ws {
		r.line(w, 0)
	}
	return r.texts, r.ok
}

// vimExprTexts reads a vim expression (vim --remote-expr EXPR).
func vimExprTexts(ws []string) ([]string, bool) {
	r := vimReader{ok: !strings.Contains(strings.Join(ws, " "), wrapperMark)}
	r.expr(strings.Join(ws, " "))
	return r.texts, r.ok
}

// vimPlusTexts reads a vim file word: +CMD runs the Ex command CMD (+N
// and +/PATTERN are commands that move the cursor).
func vimPlusTexts(ws []string) ([]string, bool) {
	c, ok := strings.CutPrefix(ws[0], "+")
	if !ok || c == "" {
		return nil, true
	}
	return vimExTexts([]string{c})
}

// line reads a line of Ex commands separated by |.
func (r *vimReader) line(s string, depth int) {
	if depth > 8 || strings.Contains(s, wrapperMark) {
		r.ok = false
		return
	}
	for s != "" && r.ok {
		s = vimSkipRange(strings.TrimLeft(s, " \t:|"))
		s = strings.TrimLeft(s, " \t")
		if s == "" || s[0] == '"' {
			return
		}
		if s[0] == '!' {
			if strings.HasPrefix(s, "!!") {
				r.ok = false // repeats the last command
			}
			r.texts = append(r.texts, s[1:])
			return
		}
		n := vimNameLen(s)
		if n == 0 {
			if strings.IndexByte("&~<>=#", s[0]) >= 0 {
				_, s = vimSplitBar(s[1:], false)
				continue
			}
			r.ok = false
			return
		}
		name, arg := s[:n], s[n:]
		bang := strings.HasPrefix(arg, "!")
		if bang {
			arg = arg[1:]
		}
		full, c, ok := vimCommand(name)
		if !ok {
			r.ok = false
			return
		}
		s = r.command(full, c, arg, bang, depth)
	}
}

// command reads the Ex command full with its argument and returns the
// commands after it.
func (r *vimReader) command(full string, c vimCmd, arg string, bang bool, depth int) string {
	switch c.kind {
	case 'r', 'w':
		a := strings.TrimLeft(arg, " \t")
		switch {
		case c.kind == 'r' && bang:
			r.texts = append(r.texts, arg) // :r!CMD
			return ""
		case strings.HasPrefix(a, "!"):
			r.texts = append(r.texts, a[1:])
			return ""
		}
	case 'g':
		a := strings.TrimLeft(arg, " \t")
		if a == "" {
			return ""
		}
		i := 1
		for i < len(a) && a[i] != a[0] {
			if a[i] == '\\' {
				i++
			}
			i++
		}
		if i < len(a) {
			r.line(a[i+1:], depth+1)
		}
		return ""
	case 'n':
		if strings.ContainsAny(arg, ":!@QK=") || strings.Contains(arg, "gq") || strings.Contains(arg, "gw") {
			r.ok = false
		}
		return ""
	case 'u':
		r.ok = false
		return ""
	case 'l':
		texts, ok := luaTexts([]string{arg})
		r.texts = append(r.texts, texts...)
		r.ok = r.ok && ok
		return ""
	case 't':
		a := strings.TrimSpace(arg)
		for strings.HasPrefix(a, "++") {
			_, a, _ = strings.Cut(a, " ")
			a = strings.TrimSpace(a)
		}
		if a == "" {
			r.ok = false // an interactive shell
		} else {
			r.texts = append(r.texts, a)
		}
		return ""
	case 'm':
		r.line(strings.TrimLeft(arg, " \t0123456789"), depth+1)
		return ""
	case 'x':
		a, rest := vimSplitBar(arg, true)
		if full == "let" && strings.ContainsAny(strings.Fields(a + " x")[0], "&$") {
			r.ok = false // sets an option or an environment variable
		}
		r.expr(a)
		return rest
	case 'k':
		a, rest := vimSplitBar(arg, false)
		prog := "make"
		if strings.Contains(full, "grep") {
			prog = "grep"
		}
		r.texts = append(r.texts, strings.TrimSpace(prog+" "+a))
		return rest
	case 's':
		a, rest := vimSplitBar(arg, false)
		for _, f := range strings.Fields(a) {
			name := f[:len(f)-len(strings.TrimLeft(f, "abcdefghijklmnopqrstuvwxyz"))]
			if vimCmdOpts[name] || vimCmdOpts[strings.TrimPrefix(name, "no")] || vimCmdOpts[strings.TrimPrefix(name, "inv")] {
				r.ok = false
			}
		}
		return rest
	case 'S':
		a, rest := vimSplitBar(arg, false)
		if strings.Contains(a, `\=`) {
			r.ok = false // the replacement is an expression
		}
		return rest
	}
	a, rest := vimSplitBar(arg, false)
	if strings.ContainsRune(a, '`') {
		r.ok = false // vim expands `CMD` in a file name with the shell
	}
	if c.kind == 'e' {
		for _, f := range strings.Fields(a) {
			if strings.HasPrefix(f, "+") && !strings.HasPrefix(f, "++") {
				texts, ok := vimPlusTexts([]string{f})
				r.texts = append(r.texts, texts...)
				r.ok = r.ok && ok
			}
		}
	}
	return rest
}

// expr reads a vim expression for the calls that run a command.
func (r *vimReader) expr(s string) {
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '"' || c == '\'':
			_, n := vimString(s[i:])
			i += n
		case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			j := i
			for j < len(s) && (isAlnumByte(s[j]) || strings.IndexByte("_:#.", s[j]) >= 0) {
				j++
			}
			name := s[i:j]
			switch {
			case strings.HasPrefix(name, "v:lua") || strings.HasPrefix(name, "nvim_"):
				r.ok = false
			case j < len(s) && s[j] == '(' && vimSinkFuncs[name]:
				v, n := vimString(s[j+1:])
				if n > 1 && j+1+n < len(s) && strings.IndexByte("),", s[j+1+n]) >= 0 {
					r.texts = append(r.texts, v)
				} else {
					r.ok = false
				}
			case j < len(s) && s[j] == '(' && vimDynamicFuncs[name]:
				r.ok = false
			}
			i = j
		default:
			i++
		}
	}
}

// vimString reads the vim string at the start of s and returns its value
// and length; n is 0 when s does not start with a quote.
func vimString(s string) (string, int) {
	if s == "" || s[0] != '"' && s[0] != '\'' {
		return "", 0
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch {
		case s[0] == '\'' && s[i] == '\'' && i+1 < len(s) && s[i+1] == '\'':
			b.WriteByte('\'')
			i++
		case s[i] == s[0]:
			return b.String(), i + 1
		case s[0] == '"' && s[i] == '\\' && i+1 < len(s):
			i++
			if e := strings.IndexByte("ntre", s[i]); e >= 0 {
				b.WriteByte("\n\t\r\x1b"[e])
			} else {
				b.WriteByte(s[i])
			}
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String(), len(s)
}

// vimSkipRange skips the range at the start of an Ex command.
func vimSkipRange(s string) string {
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case strings.IndexByte("0123456789.$%,;+- \t", c) >= 0:
			i++
		case c == '\'' && i+1 < len(s):
			i += 2
		case c == '/' || c == '?':
			j := i + 1
			for j < len(s) && s[j] != c {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			i = min(j+1, len(s))
		case c == '\\' && i+1 < len(s) && strings.IndexByte("/?&", s[i+1]) >= 0:
			i += 2
		default:
			return s[i:]
		}
	}
	return ""
}

// vimNameLen returns the length of the Ex command name at the start of s:
// letters, and digits with letters after them (py3file, vim9cmd).
func vimNameLen(s string) int {
	letter := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
	i := 0
	for i < len(s) && letter(s[i]) {
		i++
	}
	if i > 0 && i < len(s) && s[i] >= '0' && s[i] <= '9' {
		for i < len(s) && (isAlnumByte(s[i])) {
			i++
		}
	}
	return i
}

// vimCommand returns the Ex command that name stands for: a full name or
// an abbreviation of one.
func vimCommand(name string) (string, vimCmd, bool) {
	if c, ok := vimCmds[name]; ok {
		return name, c, true
	}
	found := ""
	for full, c := range vimCmds {
		if len(name) >= c.min && strings.HasPrefix(full, name) {
			if found != "" {
				return "", vimCmd{}, false
			}
			found = full
		}
	}
	return found, vimCmds[found], found != ""
}

// vimSplitBar splits an Ex command argument at the | that ends it: one
// not escaped with a backslash, and with quoted, not in a string.
func vimSplitBar(s string, quoted bool) (string, string) {
	var q byte
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' || c == 0x16:
			i++
		case q != 0:
			if c == q {
				q = 0
			}
		case quoted && (c == '"' || c == '\''):
			q = c
		case c == '|':
			return s[:i], s[i+1:]
		}
	}
	return s, ""
}

// lessPlusTexts reads a less word: +CMD and ++CMD run less commands at the
// start (less(1)): !COMMAND runs COMMAND and |M COMMAND pipes the text to
// COMMAND. +/PATTERN and +?PATTERN search; a backquote or $( in a file name
// that :e expands with the shell makes it unread.
func lessPlusTexts(ws []string) ([]string, bool) {
	c, ok := strings.CutPrefix(ws[0], "+")
	if !ok {
		return nil, true
	}
	c = strings.TrimPrefix(c, "+")
	ok = !strings.Contains(c, wrapperMark) && !strings.ContainsRune(c, '`') && !strings.Contains(c, "$(")
	if c == "" || c[0] == '/' || c[0] == '?' || c[0] == '&' {
		return nil, ok
	}
	var texts []string
	if i := strings.IndexAny(c, "!|"); i >= 0 {
		t := c[i+1:]
		if c[i] == '|' && t != "" {
			t = t[1:] // the mark letter
		}
		if t = strings.TrimSpace(t); t == "" {
			ok = false
		} else {
			texts = append(texts, t)
		}
	}
	return texts, ok
}

// lispSink is an Emacs Lisp or Guile call that runs a command: text is
// the argument that is a shell text, or -1; prog the argument that is the
// program, and args the first argument of the program, for a call that
// runs an argument vector.
type lispSink struct{ text, prog, args int }

var lispSinks = map[string]lispSink{
	// Emacs Lisp.
	"shell-command": {0, -1, 0}, "shell-command-to-string": {0, -1, 0}, "async-shell-command": {0, -1, 0},
	"compile": {0, -1, 0}, "eshell-command": {0, -1, 0}, "eshell-command-result": {0, -1, 0},
	"call-process-shell-command": {0, -1, 0}, "process-file-shell-command": {0, -1, 0},
	"start-process-shell-command": {2, -1, 0}, "start-file-process-shell-command": {2, -1, 0},
	"shell-command-on-region": {2, -1, 0}, "dired-do-shell-command": {0, -1, 0},
	"dired-do-async-shell-command": {0, -1, 0}, "call-process": {-1, 0, 4}, "process-file": {-1, 0, 4},
	"call-process-region": {-1, 2, 6}, "start-process": {-1, 2, 3}, "start-file-process": {-1, 2, 3},
	"process-lines": {-1, 0, 1}, "process-lines-ignore-status": {-1, 0, 1},
	"process-lines-handling-status": {-1, 0, 2},
	// Guile.
	"system": {0, -1, 0}, "open-input-pipe": {0, -1, 0}, "open-output-pipe": {0, -1, 0}, "open-pipe": {0, -1, 0},
	"system*": {-1, 0, 1}, "open-pipe*": {-1, 1, 2},
}

// lispDynamic are the Lisp calls that run code or a program the reader
// cannot read.
var lispDynamic = map[string]bool{"eval": true, "funcall": true, "apply": true, "primitive-eval": true,
	"primitive-load": true, "eval-string": true, "read": true, "read-from-string": true, "intern": true,
	"intern-soft": true, "symbol-function": true, "fset": true, "defalias": true, "make-process": true,
	"make-pipe-process": true, "call-interactively": true, "funcall-interactively": true, "command-execute": true,
	"execute-kbd-macro": true, "shell": true, "term": true, "ansi-term": true, "eshell": true,
	"compilation-start": true, "server-eval-at": true, "spawn": true, "execl": true, "execlp": true, "execle": true,
	"module-ref": true, "@": true, "@@": true, "load-extension": true, "dynamic-link": true, "dynamic-call": true,
	"eval-when": true, "local-eval": true, "the-environment": true}

// lispForm is a Lisp form: a list, a string or an atom.
type lispForm struct {
	list   []lispForm
	isList bool
	str    *string
	atom   string
}

type lispReader struct {
	s     string
	i     int
	texts []string
	ok    bool
}

// lispTexts reads Lisp forms (emacs --eval, guile -c) for the commands
// they run: the calls of lispSinks with literal strings. A sink called
// with an argument that is not a literal string or passed as a value, the
// calls of lispDynamic, and an expansion the guard cannot read outside a
// string make it unread.
func lispTexts(ws []string) ([]string, bool) {
	r := &lispReader{s: strings.Join(ws, " "), ok: true}
	for r.i < len(r.s) {
		f, ok := r.form(0)
		if !ok {
			if r.i < len(r.s) && (r.s[r.i] == ')' || r.s[r.i] == ']') {
				r.i++
				continue
			}
			break
		}
		r.walk(f)
	}
	return r.texts, r.ok
}

// form reads the next form; ok is false at a closing parenthesis and at
// the end.
func (r *lispReader) form(depth int) (lispForm, bool) {
	s := r.s
	for r.i < len(s) {
		c := s[r.i]
		next := byte(0)
		if r.i+1 < len(s) {
			next = s[r.i+1]
		}
		switch {
		case strings.IndexByte(" \t\n\r'`,", c) >= 0 || c == '#' && (next == '\'' || next == '(' || next == '`' || next == ','):
			r.i++
		case c == ';':
			for r.i < len(s) && s[r.i] != '\n' {
				r.i++
			}
		case c == '#' && next == '|':
			if end := strings.Index(s[r.i:], "|#"); end >= 0 {
				r.i += end + 2
			} else {
				r.i = len(s)
			}
		case c == '#' && next == ';':
			r.i += 2
			r.form(depth + 1) // a datum comment: does not run
		case c == '(' || c == '[':
			if depth > 64 {
				r.ok = false
				r.i = len(s)
				return lispForm{}, false
			}
			r.i++
			f := lispForm{isList: true}
			for {
				g, ok := r.form(depth + 1)
				if !ok {
					if r.i < len(s) {
						r.i++
					}
					return f, true
				}
				f.list = append(f.list, g)
			}
		case c == ')' || c == ']':
			return lispForm{}, false
		case c == '"':
			v, n := lispString(s[r.i:])
			r.i += n
			return lispForm{str: &v}, true
		default:
			j := r.i
			for j < len(s) && strings.IndexByte(" \t\n\r()[]\";'`,", s[j]) < 0 {
				if s[j] == '\\' || (s[j] == '?' || s[j] == '#') && j == r.i {
					j++ // ?\( and #\( are characters
				}
				j++
			}
			j = min(j, len(s))
			a := s[r.i:j]
			r.i = j
			if strings.Contains(a, wrapperMark) {
				r.ok = false
			}
			return lispForm{atom: a}, true
		}
	}
	return lispForm{}, false
}

// lispString reads the Lisp string at the start of s and returns its value
// and length.
func lispString(s string) (string, int) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == '"':
			return b.String(), i + 1
		case s[i] == '\\' && i+1 < len(s):
			i++
			if e := strings.IndexByte("ntr", s[i]); e >= 0 {
				b.WriteByte("\n\t\r"[e])
			} else if s[i] != '\n' {
				b.WriteByte(s[i])
			}
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String(), len(s)
}

// walk reads a form for the calls of lispSinks and lispDynamic.
func (r *lispReader) walk(f lispForm) {
	if !f.isList {
		if _, sink := lispSinks[f.atom]; sink || lispDynamic[f.atom] {
			r.ok = false // passed as a value (#'shell-command), called later
		}
		return
	}
	args := f.list
	if len(args) > 0 && args[0].atom != "" {
		head := args[0].atom
		args = args[1:]
		if k, ok := lispSinks[head]; ok {
			r.sink(k, args)
		} else if lispDynamic[head] {
			r.ok = false
		}
	}
	for _, a := range args {
		r.walk(a)
	}
}

// sink reads the arguments of a call of a lispSinks function.
func (r *lispReader) sink(k lispSink, args []lispForm) {
	str := func(n int) (string, bool) {
		if n >= 0 && n < len(args) && args[n].str != nil {
			return *args[n].str, true
		}
		return "", false
	}
	if k.text >= 0 {
		if t, ok := str(k.text); ok {
			r.texts = append(r.texts, t)
		} else {
			r.ok = false
		}
		return
	}
	prog, ok := str(k.prog)
	if !ok {
		r.ok = false
		return
	}
	words := []string{shellQuoteWord(prog)}
	for _, a := range args[min(k.args, len(args)):] {
		if a.str == nil {
			r.ok = false
			return
		}
		words = append(words, shellQuoteWord(*a.str))
	}
	r.texts = append(r.texts, strings.Join(words, " "))
}

// luaTok is a token of Lua code: kind 's' a string (val is its value),
// 'w' a name, 'p' punctuation, 'n' a number, 0 an expansion the guard
// cannot read, 'e' the end.
type luaTok struct {
	kind byte
	val  string
}

// luaDynamic are the Lua names that reach os and io another way or run
// code the reader cannot read.
var luaDynamic = map[string]bool{"_G": true, "_ENV": true, "load": true, "loadstring": true, "dofile": true,
	"loadfile": true, "require": true, "package": true, "debug": true, "rawget": true, "getfenv": true,
	"setfenv": true, "ffi": true, "jit": true, "module": true}

// luaTexts reads Lua code (lua -e CODE, nvim :lua) for the commands it
// runs: os.execute(CMD) and io.popen(CMD) with a literal string. The os
// and io tables used any other way and the names of luaDynamic make it
// unread.
func luaTexts(ws []string) ([]string, bool) {
	toks := luaTokens(strings.Join(ws, "\n"))
	at := func(k int) luaTok {
		if k >= 0 && k < len(toks) {
			return toks[k]
		}
		return luaTok{'e', ""}
	}
	punct := func(t luaTok, v string) bool { return t.kind == 'p' && t.val == v }
	var texts []string
	ok := true
	for k, t := range toks {
		if t.kind == 0 {
			ok = false
		}
		if t.kind != 'w' || punct(at(k-1), ".") || punct(at(k-1), ":") {
			continue // a field name
		}
		switch {
		case t.val == "os" || t.val == "io":
			want := "execute"
			if t.val == "io" {
				want = "popen"
			}
			if !punct(at(k+1), ".") || at(k+2).kind != 'w' {
				ok = false
				continue
			}
			if at(k+2).val != want {
				continue
			}
			a := at(k + 3)
			switch {
			case a.kind == 's':
				texts = append(texts, a.val)
			case punct(a, "(") && at(k+4).kind == 's' && (punct(at(k+5), ")") || punct(at(k+5), ",")):
				texts = append(texts, at(k+4).val)
			default:
				ok = false
			}
		case luaDynamic[t.val]:
			ok = false
		}
	}
	return texts, ok
}

// luaTokens splits Lua code into tokens, skipping comments.
func luaTokens(s string) []luaTok {
	var toks []luaTok
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '-' && strings.HasPrefix(s[i:], "--"):
			i += 2
			if lvl := luaLongOpen(s[i:]); lvl >= 0 {
				_, n := luaLong(s[i:], lvl)
				i += n
			} else {
				for i < len(s) && s[i] != '\n' {
					i++
				}
			}
		case c == '[' && luaLongOpen(s[i:]) >= 0:
			v, n := luaLong(s[i:], luaLongOpen(s[i:]))
			toks = append(toks, luaTok{'s', v})
			i += n
		case c == '"' || c == '\'':
			v, n := luaString(s[i:])
			toks = append(toks, luaTok{'s', v})
			i += n
		case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			j := i + 1
			for j < len(s) && (s[j] == '_' || isAlnumByte(s[j])) {
				j++
			}
			toks = append(toks, luaTok{'w', s[i:j]})
			i = j
		case c >= '0' && c <= '9':
			j := i + 1
			for j < len(s) && (isAlnumByte(s[j]) || s[j] == '.') {
				j++
			}
			toks = append(toks, luaTok{'n', s[i:j]})
			i = j
		case c == shellUnresolvedMark:
			toks = append(toks, luaTok{0, ""})
			i++
		case c == '.' && strings.HasPrefix(s[i:], ".."):
			n := 2
			if strings.HasPrefix(s[i:], "...") {
				n = 3
			}
			toks = append(toks, luaTok{'p', s[i : i+n]})
			i += n
		default:
			toks = append(toks, luaTok{'p', s[i : i+1]})
			i++
		}
	}
	return toks
}

// luaLongOpen returns the level of the Lua long bracket [[ or [==[ at the
// start of s, or -1.
func luaLongOpen(s string) int {
	if !strings.HasPrefix(s, "[") {
		return -1
	}
	n := 1
	for n < len(s) && s[n] == '=' {
		n++
	}
	if n < len(s) && s[n] == '[' {
		return n - 1
	}
	return -1
}

// luaLong reads the Lua long string of level lvl at the start of s.
func luaLong(s string, lvl int) (string, int) {
	start := lvl + 2
	end := "]" + strings.Repeat("=", lvl) + "]"
	k := strings.Index(s[start:], end)
	if k < 0 {
		return s[start:], len(s)
	}
	v := s[start : start+k]
	if strings.HasPrefix(v, "\r\n") {
		v = v[2:]
	} else if strings.HasPrefix(v, "\n") {
		v = v[1:]
	}
	return v, start + k + len(end)
}

// luaString reads the Lua quoted string at the start of s.
func luaString(s string) (string, int) {
	var b strings.Builder
	q := s[0]
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == q:
			return b.String(), i + 1
		case s[i] == '\\' && i+1 < len(s):
			i++
			switch c := s[i]; {
			case c >= '0' && c <= '9':
				v := 0
				for k := 0; k < 3 && i < len(s) && s[i] >= '0' && s[i] <= '9'; k++ {
					v = v*10 + int(s[i]-'0')
					i++
				}
				b.WriteByte(byte(v))
				i--
			case c == 'x' && i+2 < len(s) && hexDigit(s[i+1]) >= 0 && hexDigit(s[i+2]) >= 0:
				b.WriteByte(byte(hexDigit(s[i+1])*16 + hexDigit(s[i+2])))
				i += 2
			case c == 'z':
				for i+1 < len(s) && strings.IndexByte(" \t\n\r", s[i+1]) >= 0 {
					i++
				}
			case strings.IndexByte("ntrabfv", c) >= 0:
				b.WriteByte("\n\t\r\a\b\f\v"[strings.IndexByte("ntrabfv", c)])
			default:
				b.WriteByte(c)
			}
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String(), len(s)
}

// socatAddrTexts reads a socat address (socat(1)): EXEC:COMMAND runs
// COMMAND, SYSTEM:TEXT and SHELL:TEXT run TEXT with a shell. The command
// ends at the first comma outside quotes, where the address options start;
// the shell= option names the shell. ADDRESS!!ADDRESS is two addresses.
// The program gets the data of the other address on its input: one that
// reads commands from it is unread.
func socatAddrTexts(ws []string) ([]string, bool) {
	var texts []string
	ok := true
	for _, a := range strings.Split(ws[0], "!!") {
		typ, val, found := strings.Cut(a, ":")
		if strings.Contains(typ, wrapperMark) {
			ok = false
			continue
		}
		if !found {
			continue
		}
		switch strings.ToUpper(typ) {
		case "EXEC", "SYSTEM", "SHELL":
		default:
			continue
		}
		parts := socatSplit(val)
		texts = append(texts, parts[0])
		ok = ok && !feedsCode(parts[0])
		for _, o := range parts[1:] {
			if k, v, _ := strings.Cut(o, "="); strings.EqualFold(k, "shell") || strings.EqualFold(k, "sh") {
				texts = append(texts, v)
			}
		}
	}
	return texts, ok
}

// socatSplit splits a socat address value at the commas outside quotes
// and brackets, and removes the quotes.
func socatSplit(s string) []string {
	var parts []string
	var b strings.Builder
	var q byte
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case q != 0:
			if c == q {
				q = 0
			} else {
				b.WriteByte(c)
			}
		case c == '\'' || c == '"':
			q = c
		case c == '(' || c == '[' || c == '{':
			depth++
			b.WriteByte(c)
		case (c == ')' || c == ']' || c == '}') && depth > 0:
			depth--
			b.WriteByte(c)
		case c == ',' && depth == 0:
			parts = append(parts, b.String())
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	return append(parts, b.String())
}

// parallelRest reads a parallel call from its first word that is not an
// option on.
func parallelRest(argv []string, j int) []wrapperText {
	return []wrapperText{{i: j, n: len(argv) - j, read: parallelTexts, opt: ":::"}}
}

// parallelReplace matches a GNU parallel replacement string ({}, {1},
// {.}, {/}, {2/.}, {#}).
var parallelReplace = lazyRegexp(`\{(\d*)(\.|/|//|/\.|#|%)?\}`)

// parallelTexts reads the words of a parallel call from its command on
// (parallel(1)): COMMAND… ::: ARGS… runs COMMAND, its words joined with
// spaces, with a shell, once per argument, the argument in place of {} or
// after the command; ::: ARGS… with no command runs each argument as a
// command; ::: ARGS ::: ARGS combines the groups. Arguments from files
// (:::: FILE) are not listed: the command runs with arguments the shell
// gets quoted, and a file of commands is a file, as with sh FILE.
//
// A perl expression {=EXPR=} in the command is run by perl, and its value
// put in the command: the commands the expression runs are read with
// perlTexts, and the value is text the guard cannot read.
func parallelTexts(ws []string) ([]string, bool) {
	sep := func(w string) bool { return strings.HasPrefix(w, ":::") && strings.Trim(w, ":+") == "" }
	k := 0
	for k < len(ws) && !sep(ws[k]) {
		k++
	}
	cmd := strings.Join(ws[:k], " ")
	perl, perlOK := parallelExprTexts([]string{cmd})
	cmd = parallelPerlExpr.ReplaceAllString(cmd, wrapperMark)
	texts, ok := parallelCmdTexts(cmd, ws[k:], sep)
	return append(texts, perl...), ok && perlOK
}

// parallelPerlExpr matches a GNU parallel perl expression: {=EXPR=}, and
// {=N EXPR=} for the Nth argument.
var parallelPerlExpr = lazyRegexp(`(?s)\{=(.*?)=\}`)

// parallelExprTexts reads the perl expressions {=EXPR=} in the words of a
// parallel option (--tagstring, --results) or command for the commands
// they run.
func parallelExprTexts(ws []string) ([]string, bool) {
	var texts []string
	ok := true
	for _, w := range ws {
		for _, m := range parallelPerlExpr.FindAllStringSubmatch(w, -1) {
			t, o := perlTexts([]string{m[1]})
			texts = append(texts, t...)
			ok = ok && o
		}
	}
	return texts, ok
}

// parallelRplTexts reads parallel --rpl 'TAG EXPR': perl runs EXPR for
// each use of TAG.
func parallelRplTexts(ws []string) ([]string, bool) {
	_, expr, _ := strings.Cut(strings.TrimLeft(ws[0], " \t"), " ")
	return perlTexts([]string{expr})
}

// parallelParensTexts reads parallel --parens LR: the perl expressions of
// the call are written L EXPR R instead of {= EXPR =}, which the guard does
// not look for; only the default {==} leaves them read.
func parallelParensTexts(ws []string) ([]string, bool) {
	return nil, ws[0] == "{==}"
}

// parallelCmdTexts reads a parallel command cmd and the words after it.
func parallelCmdTexts(cmd string, ws []string, sep func(string) bool) ([]string, bool) {
	k := 0
	var groups [][]string
	for i := k; i < len(ws); {
		if strings.HasPrefix(ws[i], "::::") {
			groups = nil
			break
		}
		i++
		g := []string{}
		for i < len(ws) && !sep(ws[i]) {
			g = append(g, ws[i])
			i++
		}
		groups = append(groups, g)
	}
	if len(groups) == 0 {
		if cmd == "" {
			return nil, true
		}
		return []string{cmd}, true
	}
	combos := [][]string{{}}
	for _, g := range groups {
		var next [][]string
		for _, c := range combos {
			for _, a := range g {
				next = append(next, append(slices.Clone(c), a))
			}
		}
		if len(next) > 64 {
			return nil, false
		}
		combos = next
	}
	var texts []string
	for _, c := range combos {
		if cmd == "" {
			texts = append(texts, strings.Join(c, " "))
			continue
		}
		quoted := make([]string, len(c))
		for n, a := range c {
			quoted[n] = shellQuoteWord(strings.ReplaceAll(a, wrapperMark, ""))
		}
		all := strings.Join(quoted, " ")
		if !parallelReplace.MatchString(cmd) {
			texts = append(texts, cmd+" "+all)
			continue
		}
		texts = append(texts, parallelReplace.ReplaceAllStringFunc(cmd, func(m string) string {
			if n, err := strconv.Atoi(parallelReplace.FindStringSubmatch(m)[1]); err == nil && n >= 1 && n <= len(quoted) {
				return quoted[n-1]
			}
			return all
		}))
	}
	return texts, true
}

// xdotoolRest reads the words of an xdotool call (xdotool(1)): exec
// [--sync] [--args N] [--terminator T] COMMAND… runs COMMAND, its next N
// words, the words up to T, or all the words after it.
func xdotoolRest(argv []string, j int) []wrapperText {
	var out []wrapperText
	for k := j; k < len(argv); k++ {
		if argv[k] != "exec" {
			continue
		}
		k++
		n, term := -1, ""
		for k < len(argv) && strings.HasPrefix(argv[k], "--") {
			switch argv[k] {
			case "--args":
				if k+1 < len(argv) {
					n, _ = strconv.Atoi(argv[k+1])
				}
				k++
			case "--terminator":
				if k+1 < len(argv) {
					term = argv[k+1]
				}
				k++
			}
			k++
		}
		end := len(argv)
		switch {
		case n >= 0:
			end = min(k+n, len(argv))
		case term != "":
			if e := slices.Index(argv[k:], term); e >= 0 {
				end = k + e
			}
		}
		if end > k {
			out = append(out, wrapperText{i: k, n: end - k, opt: "exec"})
		}
		k = max(end-1, k)
	}
	return out
}

// xonshPython matches the Python syntax of a xonsh text, which the guard
// does not read.
var xonshPython = lazyRegexp(`[()\[\]{}@=]|\b(import|exec|eval|compile|lambda|def|class|for|while|with|if|try)\b`)

// xonshTexts reads a xonsh -c text: shell commands, read as a shell text,
// unless it holds Python syntax.
func xonshTexts(ws []string) ([]string, bool) {
	return []string{ws[0]}, !xonshPython.MatchString(ws[0])
}

// pwshNames are the parameters of pwsh (about_Pwsh), lower case; pwsh
// takes a unique prefix of one.
var pwshNames = []string{"command", "commandwithargs", "configurationname", "configurationfile", "custompipename",
	"encodedcommand", "encodedarguments", "executionpolicy", "file", "help", "inputformat", "interactive", "login",
	"mta", "noexit", "nologo", "noninteractive", "noprofile", "noprofileloadtime", "outputformat", "settingsfile",
	"sshservermode", "sta", "version", "windowstyle", "workingdirectory"}

var pwshValueParams = map[string]bool{"configurationname": true, "configurationfile": true, "custompipename": true,
	"encodedarguments": true, "executionpolicy": true, "inputformat": true, "outputformat": true, "settingsfile": true,
	"windowstyle": true, "workingdirectory": true}

// pwshParam returns the parameter the word a names, or "" when it names
// none or more than one.
func pwshParam(a string) string {
	n := strings.ToLower(strings.TrimLeft(a, "-"))
	n, _, _ = strings.Cut(n, ":")
	switch n {
	case "c":
		return "command"
	case "e", "ec":
		return "encodedcommand"
	case "f":
		return "file"
	case "cwa":
		return "commandwithargs"
	case "ep", "ex":
		return "executionpolicy"
	case "wd":
		return "workingdirectory"
	case "w":
		return "windowstyle"
	case "o", "of":
		return "outputformat"
	case "if":
		return "inputformat"
	}
	if slices.Contains(pwshNames, n) {
		return n
	}
	found := ""
	for _, p := range pwshNames {
		if n != "" && strings.HasPrefix(p, n) {
			if found != "" {
				return ""
			}
			found = p
		}
	}
	return found
}

func pwshRest(argv []string, j int) []wrapperText       { return pwshCall(argv, j, false) }
func powershellRest(argv []string, j int) []wrapperText { return pwshCall(argv, j, true) }

// pwshCall reads a pwsh or powershell call from argv[j] on. -Command
// TEXT… runs the words after it joined with spaces, and - reads the
// commands from standard input; -EncodedCommand B64 runs the UTF-16LE text
// it encodes; -File runs a script file. The first word that is not a
// parameter is the file for pwsh and the command for Windows PowerShell.
// With no command and no file, and with - as the command, the commands come
// from standard input.
func pwshCall(argv []string, j int, winps bool) []wrapperText {
	for k := j; k < len(argv); k++ {
		a := argv[k]
		if a == "-" {
			return []wrapperText{{stdin: true, opt: a}}
		}
		if !strings.HasPrefix(a, "-") {
			if winps {
				return []wrapperText{{i: k, n: len(argv) - k, read: pwshTexts, opt: "-Command"}}
			}
			return nil
		}
		switch p := pwshParam(a); {
		case p == "command" || p == "commandwithargs":
			switch {
			case k+1 >= len(argv):
				return nil
			case argv[k+1] == "-":
				return []wrapperText{{stdin: true, opt: a + " -"}}
			}
			return []wrapperText{{i: k + 1, n: len(argv) - k - 1, read: pwshTexts, opt: a}}
		case p == "encodedcommand":
			if k+1 < len(argv) {
				return []wrapperText{{i: k + 1, read: pwshEncodedTexts, opt: a}}
			}
			return nil
		case p == "file":
			return nil
		case p == "":
			return []wrapperText{{i: k, read: unreadTexts, opt: a}}
		case pwshValueParams[p] && !strings.Contains(a, ":"):
			k++
		}
	}
	return []wrapperText{{stdin: true}}
}

// pwshDynamic matches PowerShell that runs code or a program the guard
// cannot read as a shell text: Invoke-Expression, Start-Process, script
// blocks, the call and dot operators on an expression, .NET calls.
var pwshDynamic = lazyRegexp(`(?i)\biex\b|invoke|\bicm\b|start-process|\bsaps\b|\bstart\b|start-job|\bii\b|` +
	`new-object|add-type|scriptblock|executioncontext|::|&\s*[$({'"]|(^|[;|{(\s])\.\s+[$({'"]`)

// pwshTexts reads a PowerShell command text: its native commands read as
// a shell text, and pwshDynamic makes it unread.
func pwshTexts(ws []string) ([]string, bool) {
	s := strings.Join(ws, " ")
	return []string{s}, !pwshDynamic.MatchString(s)
}

// pwshEncodedTexts reads a pwsh -EncodedCommand value: base64 of UTF-16LE
// text.
func pwshEncodedTexts(ws []string) ([]string, bool) {
	raw, err := base64.StdEncoding.DecodeString(ws[0])
	if err != nil || len(raw)%2 != 0 {
		return nil, false
	}
	u := make([]uint16, len(raw)/2)
	for k := range u {
		u[k] = uint16(raw[2*k]) | uint16(raw[2*k+1])<<8
	}
	return pwshTexts([]string{string(utf16.Decode(u))})
}
