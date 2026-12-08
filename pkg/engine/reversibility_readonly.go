package engine

import (
	"regexp"
	"strings"
)

// The read-only vocabulary of the reversibility classifier: the programs and
// program forms a coding agent runs to look at a tree, a repository or a
// file, which change nothing and so are reversible. Each check proves a form
// reads only; a form it cannot prove stays unknown. Nothing here runs or
// expands the command.

// readOnlyProgram classifies the programs whose read-only use depends on
// their arguments. ok is false for any other program.
func readOnlyProgram(prog string, args []string) (ReversibilityClass, bool) {
	switch {
	case prog == "sed":
		// sed -i is handled by isMutatingProg before this point.
		if sedReadsOnly(args) {
			return Reversible, true
		}
		return Unknown, true
	case prog == "awk" || prog == "gawk" || prog == "mawk" || prog == "nawk":
		if awkReadsOnly(args) {
			return Reversible, true
		}
		return Unknown, true
	case isPythonProg(prog):
		if pythonArgsReadOnly(args) {
			return Reversible, true
		}
		return Unknown, true
	case prog == "go":
		if goReadsOnly(args) {
			return Reversible, true
		}
		return Unknown, true
	case prog == "cargo":
		if len(args) > 0 && args[0] == "metadata" {
			return Reversible, true
		}
		return Unknown, true
	case prog == "rg":
		// --pre runs a program on every file it searches.
		for _, a := range args {
			if a == "--pre" || strings.HasPrefix(a, "--pre=") || strings.HasPrefix(a, "--pre-glob") {
				return Unknown, true
			}
		}
		return Reversible, true
	case prog == "fd" || prog == "fdfind":
		// -x/-X run a program on every match.
		for _, a := range args {
			if a == "-x" || a == "-X" || strings.HasPrefix(a, "--exec") {
				return Unknown, true
			}
		}
		return Reversible, true
	case prog == "gh":
		// The gh_read profile's reading: a verified read of pr, issue,
		// repo or release.
		if match, _ := classifyGH(args); !match {
			return Reversible, true
		}
		return Unknown, true
	case prog == "systemctl":
		if systemctlReadsOnly(args) {
			return Reversible, true
		}
		return Unknown, true
	case prog == "journalctl":
		for _, a := range args {
			if strings.HasPrefix(a, "--vacuum") || a == "--rotate" || a == "--flush" ||
				a == "--sync" || strings.HasSuffix(a, "relinquish-var") || a == "--setup-keys" ||
				a == "--update-catalog" {
				return Unknown, true
			}
		}
		return Reversible, true
	case prog == "tree":
		// tree -o FILE writes its listing to FILE.
		for _, a := range args {
			if strings.HasPrefix(a, "-o") || strings.HasPrefix(a, "--output") {
				return Recoverable, true
			}
		}
		return Reversible, true
	case prog == "file":
		// file -C compiles a magic file and writes the result.
		for _, a := range args {
			if a == "-C" || a == "--compile" {
				return Recoverable, true
			}
		}
		return Reversible, true
	}
	return "", false
}

// isPythonProg reports whether prog is a Python interpreter name.
func isPythonProg(prog string) bool {
	return prog == "python" || prog == "python3" || prog == "python2" ||
		pythonVersionedRe.MatchString(prog)
}

var pythonVersionedRe = regexp.MustCompile(`^python[23]\.[0-9]+$`)

// shellReservedPrefix are the reserved words that can stand before the
// command of a segment once the tokenizer has split the text on ; & | and
// newlines. They are grammar, so the word after them is the command.
var shellReservedPrefix = map[string]bool{
	"!": true, "{": true, "}": true, "if": true, "then": true, "elif": true,
	"else": true, "fi": true, "do": true, "done": true, "while": true,
	"until": true, "esac": true,
}

// stripReservedWords removes leading reserved words. header is true when the
// segment is the head of a for or select loop (`for f in a b`): it names
// the words to loop over and runs no program of its own; the command
// substitutions in it are classified separately.
func stripReservedWords(words []shellToken) (rest []shellToken, header bool) {
	for len(words) > 0 {
		w := words[0]
		if w.unresolved || w.raw != w.value {
			return words, false
		}
		if (w.value == "for" || w.value == "select") && len(words) >= 2 {
			return nil, true
		}
		if !shellReservedPrefix[w.value] {
			return words, false
		}
		words = words[1:]
	}
	return words, false
}

// systemctlReadsOnly accepts the systemctl subcommands that only report.
func systemctlReadsOnly(args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		switch a {
		case "status", "show", "cat", "is-active", "is-enabled", "is-failed",
			"is-system-running", "list-units", "list-unit-files", "list-timers",
			"list-sockets", "list-dependencies", "list-jobs", "help":
			return true
		}
		return false
	}
	return false
}

// goReadsOnly accepts go list, go vet and go version. An option that runs
// another program (-vettool, -toolexec, -exec) or lets go rewrite go.mod
// (-mod=mod) is not proven read-only.
func goReadsOnly(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "version":
		return true
	case "list", "vet":
	default:
		return false
	}
	for _, a := range args[1:] {
		name := strings.TrimLeft(a, "-")
		if !strings.HasPrefix(a, "-") {
			continue
		}
		if strings.HasPrefix(name, "vettool") || strings.HasPrefix(name, "toolexec") ||
			strings.HasPrefix(name, "exec") || name == "mod=mod" || strings.HasPrefix(name, "o=") || name == "o" {
			return false
		}
	}
	return true
}

// ── git ─────────────────────────────────────────────────────────────────

// gitGlobalValueOpts are the git options before the subcommand that take a
// separate value.
var gitGlobalValueOpts = map[string]bool{
	"-C": true, "--git-dir": true, "--work-tree": true, "--namespace": true,
	"--super-prefix": true, "--list-cmds": true,
}

// gitReadSubcommands only read the repository, whatever their arguments,
// except for the output options gitReadArgsOK refuses.
var gitReadSubcommands = map[string]bool{
	"status": true, "log": true, "show": true, "diff": true, "blame": true,
	"annotate": true, "ls-files": true, "ls-tree": true, "cat-file": true,
	"shortlog": true, "rev-parse": true, "rev-list": true, "describe": true,
	"name-rev": true, "merge-base": true, "for-each-ref": true, "show-ref": true,
	"show-branch": true, "count-objects": true, "check-ignore": true,
	"check-attr": true, "grep": true, "whatchanged": true, "version": true,
	"var": true, "diff-tree": true, "diff-files": true, "diff-index": true,
	"cherry": true, "range-diff": true, "ls-remote": true, "verify-commit": true,
	"verify-tag": true,
}

// splitGitArgs returns the subcommand and its arguments after the global
// options. ok is false when a global option is one that changes what git
// runs (-c, --config-env, --exec-path=, -p) or the subcommand is missing.
func splitGitArgs(args []string) (sub string, rest []string, ok bool) {
	i := 0
	for i < len(args) {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			break
		}
		switch {
		case a == "-c" || strings.HasPrefix(a, "--config-env") || strings.HasPrefix(a, "--exec-path=") ||
			a == "-p" || a == "--paginate":
			return "", nil, false
		case gitGlobalValueOpts[a]:
			i += 2
		default:
			i++
		}
	}
	if i >= len(args) {
		return "", nil, false
	}
	return args[i], args[i+1:], true
}

// gitReadsOnly reports whether a git command line (the words after "git")
// only reads the repository.
func gitReadsOnly(args []string) bool {
	sub, rest, ok := splitGitArgs(args)
	if !ok {
		return false
	}
	for _, a := range rest {
		if strings.HasPrefix(a, "--output") || a == "--ext-diff" ||
			(sub == "grep" && (strings.HasPrefix(a, "-O") || strings.HasPrefix(a, "--open-files-in-pager"))) {
			return false
		}
	}
	if gitReadSubcommands[sub] {
		return true
	}
	positional := func() []string {
		var out []string
		for _, a := range rest {
			if !strings.HasPrefix(a, "-") {
				out = append(out, a)
			}
		}
		return out
	}
	has := func(names ...string) bool {
		for _, a := range rest {
			for _, n := range names {
				if a == n || strings.HasPrefix(a, n+"=") {
					return true
				}
			}
		}
		return false
	}
	switch sub {
	case "worktree":
		return len(rest) > 0 && rest[0] == "list"
	case "stash":
		return len(rest) > 0 && (rest[0] == "list" || rest[0] == "show")
	case "reflog":
		return len(rest) == 0 || rest[0] == "show" || strings.HasPrefix(rest[0], "-")
	case "submodule":
		return len(rest) > 0 && rest[0] == "status"
	case "config":
		if len(rest) > 0 && (rest[0] == "get" || rest[0] == "list") {
			return !has("--add", "--unset", "--unset-all", "--replace-all", "--edit", "-e", "--rename-section", "--remove-section")
		}
		writes := has("--add", "--unset", "--unset-all", "--replace-all", "--edit", "-e", "--rename-section", "--remove-section")
		if !has("--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l", "--get-color", "--get-colorbool") {
			// `git config KEY` with one operand prints the value.
			return !writes && len(positional()) == 1
		}
		return !has("--add", "--unset", "--unset-all", "--replace-all", "--edit", "-e", "--rename-section", "--remove-section")
	case "remote":
		if len(rest) == 0 {
			return true
		}
		switch rest[0] {
		case "-v", "--verbose", "get-url", "show":
			return true
		}
		return false
	case "branch":
		// A listing: no positional, or a pattern after --list, and no
		// option that creates, deletes, moves, copies or sets upstream.
		for _, a := range rest {
			if !strings.HasPrefix(a, "-") {
				continue
			}
			switch {
			case a == "-a" || a == "--all" || a == "-r" || a == "--remotes" || a == "-v" || a == "-vv" ||
				a == "--verbose" || a == "-l" || a == "--list" || a == "--show-current" ||
				a == "--no-color" || a == "--color" || a == "-i" || a == "--ignore-case" ||
				strings.HasPrefix(a, "--format=") || strings.HasPrefix(a, "--sort=") ||
				strings.HasPrefix(a, "--contains") || strings.HasPrefix(a, "--no-contains") ||
				strings.HasPrefix(a, "--merged") || strings.HasPrefix(a, "--no-merged") ||
				strings.HasPrefix(a, "--points-at") || strings.HasPrefix(a, "--column") ||
				strings.HasPrefix(a, "--abbrev"):
			default:
				return false
			}
		}
		return len(positional()) == 0 || has("--list", "-l", "--contains", "--merged", "--no-merged", "--points-at", "--no-contains")
	case "tag":
		if len(rest) == 0 {
			return true
		}
		if !has("-l", "--list") {
			return false
		}
		return !has("-d", "--delete", "-a", "-s", "-f", "--force", "-m", "-F")
	}
	return false
}

// ── sed ─────────────────────────────────────────────────────────────────

// sedReadsOnly reports whether a sed call (without -i, which is a write)
// only prints: every option is one that changes how sed reads or prints,
// and every script is made of commands that print, delete from the pattern
// space or move between lines. w, W and e (write a file, run a command) and
// the s flags w and e are refused; a script file (-f) cannot be read here.
func sedReadsOnly(args []string) bool {
	var scripts []string
	haveE := false
	operands := 0
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			operands += len(args) - i - 1
			i = len(args)
		case a == "-n" || a == "--quiet" || a == "--silent" || a == "-E" || a == "-r" ||
			a == "--regexp-extended" || a == "-s" || a == "--separate" || a == "-z" ||
			a == "--null-data" || a == "-u" || a == "--unbuffered" || a == "--posix" ||
			a == "--debug" || a == "--sandbox" || strings.HasPrefix(a, "--line-length="):
		case a == "-l":
			i++
		case a == "-e" || a == "--expression":
			if i+1 >= len(args) {
				return false
			}
			scripts = append(scripts, args[i+1])
			haveE = true
			i++
		case strings.HasPrefix(a, "--expression="):
			scripts = append(scripts, strings.TrimPrefix(a, "--expression="))
			haveE = true
		case strings.HasPrefix(a, "--"):
			return false
		case strings.HasPrefix(a, "-") && len(a) > 1:
			// A cluster of short options: -nE, -ne 'p', -n -e.
			for j := 1; j < len(a); j++ {
				switch a[j] {
				case 'n', 'E', 'r', 's', 'z', 'u':
				case 'e':
					v := a[j+1:]
					if v == "" {
						if i+1 >= len(args) {
							return false
						}
						i++
						v = args[i]
					}
					scripts = append(scripts, v)
					haveE = true
					j = len(a)
				case 'l':
					if j+1 == len(a) {
						i++
					}
					j = len(a)
				default:
					return false
				}
			}
		default:
			if !haveE && len(scripts) == 0 {
				scripts = append(scripts, a)
			} else {
				operands++
			}
		}
	}
	if len(scripts) == 0 {
		return false
	}
	for _, s := range scripts {
		if !sedScriptReadsOnly(s) {
			return false
		}
	}
	return true
}

// sedScriptReadsOnly parses a sed script conservatively. It accepts
// addresses (line numbers, $, /regex/, \cregexc, first~step, addr,+N) and the
// commands p P d D q Q = l n N g G h H x z F { } b t T : a i c y s r R, with s
// flags drawn from g p i I m M and digits. Anything else is refused.
func sedScriptReadsOnly(s string) bool {
	i, n := 0, len(s)
	skipSpace := func() {
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
	}
	// delimited reads a delimited part starting after the delimiter d and
	// returns false when it does not close.
	delimited := func(d byte) bool {
		for i < n {
			c := s[i]
			if c == '\\' {
				i += 2
				continue
			}
			if c == '\n' && d != '\n' {
				return false
			}
			i++
			if c == d {
				return true
			}
		}
		return false
	}
	address := func() bool {
		switch {
		case i < n && s[i] >= '0' && s[i] <= '9':
			for i < n && ((s[i] >= '0' && s[i] <= '9') || s[i] == '~') {
				i++
			}
		case i < n && s[i] == '$':
			i++
		case i < n && s[i] == '/':
			i++
			if !delimited('/') {
				return false
			}
			for i < n && (s[i] == 'I' || s[i] == 'M') {
				i++
			}
		case i+1 < n && s[i] == '\\':
			d := s[i+1]
			i += 2
			if !delimited(d) {
				return false
			}
		}
		return true
	}
	label := func() {
		for i < n && s[i] != ';' && s[i] != '\n' && s[i] != '}' {
			i++
		}
	}
	for {
		for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == ';') {
			i++
		}
		if i >= n {
			return true
		}
		if !address() {
			return false
		}
		skipSpace()
		if i < n && s[i] == ',' {
			i++
			skipSpace()
			if i < n && (s[i] == '+' || s[i] == '~') {
				i++
				for i < n && s[i] >= '0' && s[i] <= '9' {
					i++
				}
			} else if !address() {
				return false
			}
		}
		skipSpace()
		for i < n && s[i] == '!' {
			i++
			skipSpace()
		}
		if i >= n {
			return false
		}
		c := s[i]
		i++
		switch c {
		case '{':
			continue // a block: its first command follows directly
		case 'p', 'P', 'd', 'D', '=', 'n', 'N', 'g', 'G', 'h', 'H', 'x', 'z', 'F', '}':
		case 'q', 'Q', 'l', 'L':
			skipSpace()
			for i < n && s[i] >= '0' && s[i] <= '9' {
				i++
			}
		case 'b', 't', 'T', ':':
			label()
		case 'a', 'i', 'c', 'r', 'R':
			// Text to print, or a file to read into the output: runs to
			// the end of the line.
			for i < n && s[i] != '\n' {
				if s[i] == '\\' {
					i++
				}
				i++
			}
		case 's', 'y':
			if i >= n || s[i] == '\n' || s[i] == '\\' {
				return false
			}
			d := s[i]
			i++
			if !delimited(d) || !delimited(d) {
				return false
			}
			if c == 's' {
				for i < n && strings.IndexByte("gpiImM0123456789", s[i]) >= 0 {
					i++
				}
			}
		default:
			return false
		}
		skipSpace()
		if i < n && s[i] != ';' && s[i] != '\n' && s[i] != '}' {
			return false
		}
	}
}

// ── awk ─────────────────────────────────────────────────────────────────

// awkReadsOnly reports whether an awk call only prints to standard output:
// no program file, no option that loads code or writes a file, and a
// program text with no pipe, no system(), no @-directive and no print or
// printf redirected with > or >>.
func awkReadsOnly(args []string) bool {
	program := ""
	have := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			if !have && i+1 < len(args) {
				program, have = args[i+1], true
			}
			i = len(args)
		case a == "-F" || a == "-v" || a == "--field-separator" || a == "--assign":
			i++
		case strings.HasPrefix(a, "-F") || strings.HasPrefix(a, "-v") ||
			strings.HasPrefix(a, "--field-separator=") || strings.HasPrefix(a, "--assign="):
		case a == "-e" || a == "--source":
			if i+1 >= len(args) || have {
				return false
			}
			program, have = args[i+1], true
			i++
		case a == "-b" || a == "-c" || a == "-P" || a == "-n" || a == "-S" || a == "--sandbox" ||
			a == "-N" || a == "-M" || a == "--posix" || a == "--traditional" || a == "--characters-as-bytes":
		case strings.HasPrefix(a, "-"):
			return false // -f, -i, -l, -o, -p, -d, -E and the rest
		default:
			if !have {
				program, have = a, true
			}
		}
	}
	if !have {
		return false
	}
	if strings.ContainsAny(program, "|@") || awkSystemRe.MatchString(program) {
		return false
	}
	for _, loc := range awkPrintRe.FindAllStringIndex(program, -1) {
		end := loc[1]
		for end < len(program) && strings.IndexByte(";}\n", program[end]) < 0 {
			if program[end] == '>' {
				return false
			}
			end++
		}
	}
	return true
}

var (
	awkSystemRe = regexp.MustCompile(`\bsystem\b`)
	awkPrintRe  = regexp.MustCompile(`\bprintf?\b`)
)

// ── python ──────────────────────────────────────────────────────────────

// pythonArgsReadOnly accepts `python -c CODE [ARG...]` whose code only reads
// and prints (pythonCodeReadsOnly), and `python -m json.tool [FILE]`, after
// options that do not change what runs.
func pythonArgsReadOnly(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-c":
			return i+1 < len(args) && pythonCodeReadsOnly(args[i+1])
		case a == "-m":
			if i+1 >= len(args) || args[i+1] != "json.tool" {
				return false
			}
			files := 0
			for _, r := range args[i+2:] {
				if !strings.HasPrefix(r, "-") {
					files++
				}
			}
			return files <= 1
		case len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.Trim(a[1:], "IESBusqbO") == "":
		default:
			return false
		}
	}
	return false
}

// pythonReadModules are modules a read-only one-liner may import. None of
// them writes a file, runs a program or opens a connection through an
// attribute that is not refused by name below.
var pythonReadModules = map[string]bool{
	"json": true, "sys": true, "re": true, "math": true, "collections": true,
	"itertools": true, "functools": true, "statistics": true, "datetime": true,
	"time": true, "pprint": true, "textwrap": true, "string": true, "csv": true,
	"base64": true, "hashlib": true, "struct": true, "glob": true, "fnmatch": true,
	"decimal": true, "fractions": true, "unicodedata": true, "html": true,
	"difflib": true, "heapq": true, "bisect": true, "random": true, "uuid": true,
	"shlex": true, "tomllib": true, "zlib": true, "binascii": true,
	"ipaddress": true, "calendar": true, "pathlib": true, "urllib.parse": true,
	"ast": true, "enum": true, "keyword": true,
}

// pythonRefusedNames are names that can write, delete, run, connect or reach
// a module that does. Any of them anywhere in the code (strings included)
// leaves it unproven.
var pythonRefusedNames = map[string]bool{
	"os": true, "modules": true, "subprocess": true, "system": true, "popen": true,
	"exec": true, "eval": true, "compile": true, "globals": true, "locals": true,
	"vars": true, "breakpoint": true, "help": true, "remove": true, "unlink": true,
	"rmdir": true, "removedirs": true, "rmtree": true, "rename": true, "renames": true,
	"mkdir": true, "makedirs": true, "chmod": true, "chown": true, "lchown": true,
	"truncate": true, "write_text": true, "write_bytes": true, "touch": true,
	"symlink": true, "symlink_to": true, "link": true, "hardlink_to": true,
	"link_to": true, "socket": true, "urlopen": true, "request": true,
	"requests": true, "inspect": true, "getmembers": true, "importlib": true,
	"import_module": true, "attrgetter": true, "methodcaller": true, "ctypes": true,
	"pickle": true, "marshal": true, "kill": true, "fork": true, "putenv": true,
	"setattr": true, "delattr": true, "spawn": true, "startfile": true,
	"tempfile": true, "shutil": true, "io": true, "codecs": true,
}

var (
	pyIdentRe = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
	pyOpenRe  = regexp.MustCompile(`\bopen\b`)
)

// pythonCodeReadsOnly reports whether Python source, read conservatively as
// text, can only read files and print. It imports only pythonReadModules,
// names nothing in pythonRefusedNames, uses no dunder name and no private
// attribute, and every open() is a call in read mode. It does not parse
// Python: a program it cannot prove this way is unknown.
func pythonCodeReadsOnly(code string) bool {
	code = pythonStripComments(code)
	if strings.TrimSpace(code) == "" || strings.Contains(code, "__") || pyPrivateAttrRe.MatchString(code) {
		return false
	}
	pathlib, ok := pythonImportsReadOnly(code)
	if !ok {
		return false
	}
	for _, id := range pyIdentRe.FindAllString(code, -1) {
		if pythonRefusedNames[id] || strings.Contains(id, "getattr") ||
			(pathlib && (id == "replace" || id == "open")) {
			return false
		}
	}
	for _, loc := range pyOpenRe.FindAllStringIndex(code, -1) {
		if !pythonOpenReads(code[loc[1]:]) {
			return false
		}
	}
	return true
}

// pythonStripComments removes "#" comments from Python source. It respects
// quotes, and refuses to guess when a triple-quoted string is present by
// returning the text unchanged. Without this, a comment could hold a closing
// parenthesis and split a call, so that
//
//	open(
//	# )
//	p, 'w').write(x)
//
// was read as a read-only open() and the write ran unreviewed.
func pythonStripComments(code string) string {
	if strings.Contains(code, `"""`) || strings.Contains(code, "'''") {
		return code
	}
	var b strings.Builder
	var quote byte
	for i := 0; i < len(code); i++ {
		c := code[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(code) {
				b.WriteByte(c)
				i++
				b.WriteByte(code[i])
				continue
			}
			if c == quote {
				quote = 0
			}
			b.WriteByte(c)
			continue
		}
		if c == '#' {
			for i < len(code) && code[i] != '\n' {
				i++
			}
			if i < len(code) {
				b.WriteByte('\n')
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
		}
		b.WriteByte(c)
	}
	return b.String()
}

var pyPrivateAttrRe = regexp.MustCompile(`\.\s*_`)

// pythonImportsReadOnly checks every import statement: each must stand at
// the start of a statement (after a newline or ;), import only
// pythonReadModules, and name no private or star import. pathlib reports
// whether pathlib was imported.
func pythonImportsReadOnly(code string) (pathlib, ok bool) {
	stmts := strings.FieldsFunc(code, func(r rune) bool { return r == ';' || r == '\n' })
	seen := 0
	for _, st := range stmts {
		st = strings.TrimSpace(st)
		var mods []string
		switch {
		case strings.HasPrefix(st, "import "):
			for _, part := range strings.Split(strings.TrimPrefix(st, "import "), ",") {
				f := strings.Fields(part)
				if len(f) == 0 || (len(f) != 1 && (len(f) != 3 || f[1] != "as")) {
					return false, false
				}
				mods = append(mods, f[0])
			}
		case strings.HasPrefix(st, "from "):
			f := strings.Fields(st)
			if len(f) < 4 || f[2] != "import" {
				return false, false
			}
			mods = append(mods, f[1])
			names := strings.Trim(strings.Join(f[3:], " "), "() \t")
			for _, part := range strings.Split(names, ",") {
				nf := strings.Fields(part)
				if len(nf) == 0 || nf[0] == "*" || strings.HasPrefix(nf[0], "_") {
					return false, false
				}
			}
		default:
			continue
		}
		seen++
		for _, m := range mods {
			if !pythonReadModules[m] {
				return false, false
			}
			if m == "pathlib" {
				pathlib = true
			}
		}
	}
	// An import anywhere else (after a colon, inside a string) is not read.
	if len(pyImportWordRe.FindAllStringIndex(code, -1)) != seen {
		return false, false
	}
	return pathlib, true
}

var pyImportWordRe = regexp.MustCompile(`\bimport\b`)

// pythonOpenReads reads the text after the name open: it must be a call
// whose arguments are a path and, at most, a read mode ('r', 'rb', 'rt')
// given as the second argument or as mode=, plus encoding=, errors= or
// newline=.
func pythonOpenReads(rest string) bool {
	rest = strings.TrimLeft(rest, " \t")
	if !strings.HasPrefix(rest, "(") {
		return false
	}
	args, ok := pythonCallArgs(rest)
	if !ok || len(args) == 0 {
		return false
	}
	for k, a := range args {
		a = strings.TrimSpace(a)
		name, value, kw := strings.Cut(a, "=")
		if kw && pyIdentRe.FindString(strings.TrimSpace(name)) == strings.TrimSpace(name) {
			switch strings.TrimSpace(name) {
			case "mode":
				if !pythonReadMode(strings.TrimSpace(value)) {
					return false
				}
			case "encoding", "errors", "newline":
			default:
				return false
			}
			continue
		}
		switch k {
		case 0:
			// The path must be a literal. Anything computed - a variable, a
			// concatenation such as '/home/u/' + chr(46) + 'ssh/id_ed25519', a
			// call - cannot be checked, so the program is not proven to only
			// read.
			if len(a) < 2 || (a[0] != '\'' && a[0] != '"') || a[len(a)-1] != a[0] {
				return false
			}
		case 1:
			if !pythonReadMode(a) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func pythonReadMode(lit string) bool {
	switch lit {
	case `'r'`, `"r"`, `'rb'`, `"rb"`, `'rt'`, `"rt"`, `'br'`, `"br"`:
		return true
	}
	return false
}

// pythonCallArgs splits the argument list of a call that starts at the
// opening parenthesis of s into its top-level arguments.
func pythonCallArgs(s string) ([]string, bool) {
	depth := 0
	var quote byte
	start := 1
	var out []string
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				if strings.TrimSpace(s[start:i]) != "" {
					out = append(out, s[start:i])
				}
				return out, true
			}
		case ',':
			if depth == 1 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return nil, false
}

// pythonHereDocRuns reports whether a Python call reads its program from
// standard input: no -c, -m or script operand, or the operand "-".
func pythonHereDocRuns(args []string) bool {
	for _, a := range args {
		switch {
		case a == "-":
			return true
		case len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.Trim(a[1:], "IESBusqbO") == "":
		default:
			return false
		}
	}
	return true
}
