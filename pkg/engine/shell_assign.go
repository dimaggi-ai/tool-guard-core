package engine

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// leadingAssignReadings is assignReadings without command substitution: the
// literal reading and the empty reading. The guard classifier reads the
// literal one.
func leadingAssignReadings(cmd string) (literal, empty string, ok bool) {
	r, ok := assignReadings(cmd, false)
	if !ok {
		return "", "", false
	}
	return r.texts[0], r.texts[len(r.texts)-1], true
}

// assignReading is what assignReadings returns.
type assignReading struct {
	// texts are the command with each use of a resolved name replaced.
	// The first holds every value (the literal reading); the last holds
	// none (the empty reading); between them are the readings where only
	// some names are empty.
	texts []string
	// fresh are the values that name a path the text does not spell out:
	// a new temporary file, or a name with the process ID in it.
	fresh []assignFresh
}

// assignFresh is a value whose last part is not in the text.
type assignFresh struct {
	// dir is the absolute directory the value is in.
	dir string
	// pattern is the last part of a value with $$ or $RANDOM in it, the
	// number written as "*" ("x.*" for /tmp/x.$$). It is "" for a value of
	// mktemp, which makes a new file or directory in dir.
	pattern string
}

// assignReadings reads a command that starts with assignments and uses them
// later:
//
//	S=/tmp/out; make > $S/build.log
//	f=out.txt; rm -f "$f"
//	tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
//
// Without it each use is an unresolved variable and the protected-path check
// denies the command, although every part of the path is in the command.
//
// The texts it returns put a value at each use of a resolved name. In the
// first, each use holds the assigned value. In the last, each use holds
// nothing: that is what the command does in a shell where the assignment
// has no effect (PowerShell reads "S=/tmp/out" as a command name; a read-only
// name keeps no new value). Between them are the texts where only the names
// that can be empty when they are used hold nothing: a value of mktemp
// (mktemp fails and prints nothing), a name assigned after a trap (the shell
// can exit before the assignment), and a name assigned after && that follows
// one of those. A caller that guards a path checks every text and takes the
// strictest answer.
//
// ok is false, and the command must be checked as written, unless every one
// of these holds. They are deliberately narrow: a use the function is not
// sure about stays unresolved, which the callers treat as before.
//
//   - The assignments are the first commands of the text, each of the form
//     NAME=value or NAME="value" and ended by ";", a newline or "&&". Trap
//     commands with a single-quoted action may stand between them. The value
//     is one of:
//     literal text of letters, digits and _ . / + : @ % , -, with no
//     expansion, no glob and no space, and a tilde only where the shell
//     does not expand it (assignTildeLiteral);
//     such text with $$, $RANDOM or ${RANDOM} in its last part, after an
//     absolute directory (/tmp/x.$$); the reading writes each as "0";
//     with subst, $(mktemp ...) whose options and template are plain words
//     (assignMktemp); the reading writes the new path with its X's.
//   - The text's quotes balance, and it holds no unquoted backquote, no
//     backslash outside single quotes, no "#" outside quotes and no ANSI-C
//     quoting ($'...'); see unquotedHazards. It holds no eval, source or
//     "." command either. With none of these a quote is opened and closed
//     by its own character only, so the function knows which uses the first
//     shell expands, and no later text can assign the name through a
//     string. Inside single quotes a backslash and a "#" are plain text,
//     which is what lets a command that carries them only inside single
//     quotes still be read.
//   - After the assignments the only expansions are uses of the resolved
//     names, and no command can give one of them a new value or run hidden
//     text (assignCodePlain).
//   - A name is assigned once, is not a name a shell gives a meaning to, and
//     is used only as $NAME or ${NAME}, outside single quotes, not followed
//     by "[" or ":" (zsh subscripts and modifiers). A use in the
//     single-quoted action of a trap command counts: the shell runs it as
//     code when it exits, and by then the name holds its one value. A use in
//     other single quotes, which a child shell would expand to nothing,
//     leaves the name unresolved. A use of a name whose value is a new path
//     must start a word, so the directory checked is the directory used.
func assignReadings(cmd string, subst bool) (assignReading, bool) {
	var none assignReading
	if unquotedHazards(cmd) {
		return none, false
	}
	for _, bad := range []string{"<<", "<(", ">("} {
		if strings.Contains(cmd, bad) {
			return none, false
		}
	}
	if assignRunsText.MatchString(cmd) {
		return none, false
	}
	// An IFS assignment anywhere in the command can split an unquoted $NAME at run
	// time into the name of a variable that was never assigned, so a later
	// "printf -v $NAME" rebinds the name the reading rests on. The reading is
	// dropped, and a write through that name is judged unresolved.
	if ifsAssignRe.MatchString(cmd) {
		return none, false
	}

	// The leading assignments and traps. An assignment is kept as written
	// in every reading, and is not code the later checks read.
	values := map[string]assignValue{}
	dropped := map[string]bool{}
	maybeEmpty := map[string]bool{}
	spans := map[int]int{} // start of an assignment -> its end
	pos, trapped, cond := 0, false, false
	for {
		if m := assignHeadTrap.FindStringIndex(cmd[pos:]); m != nil {
			trapped = true
			cond = cond || strings.HasSuffix(cmd[pos:pos+m[1]], "&&")
			pos += m[1]
			continue
		}
		m := assignHeadName.FindStringSubmatchIndex(cmd[pos:])
		if m == nil {
			break
		}
		name := cmd[pos+m[2] : pos+m[3]]
		v, n, ok := assignHeadValue(cmd[pos+m[1]:], cmd, subst)
		if !ok {
			break
		}
		end := pos + m[1] + n
		loc := assignHeadEnd.FindStringIndex(cmd[end:])
		if loc == nil {
			break
		}
		t := cmd[end : end+loc[1]]
		end += len(t)
		if _, seen := values[name]; seen || dropped[name] || assignSpecialName(name) {
			delete(values, name)
			dropped[name] = true
		} else {
			values[name] = v
			if trapped || cond || v.kind == assignKindMktemp {
				maybeEmpty[name] = true
			}
		}
		// A command after && runs only when the one before it succeeds:
		// after a mktemp that failed, a name assigned there keeps no value.
		cond = strings.HasSuffix(t, "&&") && (cond || v.kind == assignKindMktemp)
		spans[pos] = end
		pos = end
	}
	if len(values) == 0 {
		return none, false
	}

	// The uses of the names.
	type use struct {
		start, end int
		name       string
		quoted     bool
	}
	var uses []use
	var bodies [][2]int
	single, double := false, false
	bodyEnd := -1 // the closing quote of the trap action being read
	for i := 0; i < len(cmd); i++ {
		if e, ok := spans[i]; ok {
			i = e - 1
			continue
		}
		c := cmd[i]
		if i == bodyEnd {
			if double {
				return none, false
			}
			bodyEnd = -1
			continue
		}
		switch {
		case c == '\'' && !double && bodyEnd < 0:
			if !single && assignTrapBodyAt(cmd, i) {
				bodyEnd = i + 1 + strings.IndexByte(cmd[i+1:], '\'')
				bodies = append(bodies, [2]int{i + 1, bodyEnd})
				continue
			}
			single = !single
			continue
		case c == '"' && !single:
			double = !double
			continue
		}
		if !isNameStart(c) || (i > 0 && isNameChar(cmd[i-1])) {
			continue
		}
		j := i
		for j < len(cmd) && isNameChar(cmd[j]) {
			j++
		}
		name := cmd[i:j]
		if _, tracked := values[name]; !tracked {
			i = j - 1
			continue
		}
		start, end, isUse := i, j, false
		// zsh flags ($=v splits, $~v globs, $^v distributes) may stand
		// between "$" or "${" and the name. A value with no space and no
		// glob character reads the same under each of them.
		f := i
		for f > 0 && isZshParamFlag(cmd[f-1]) {
			f--
		}
		switch {
		case f >= 1 && cmd[f-1] == '$' && (f < 2 || cmd[f-2] != '$'):
			start, isUse = f-1, true
			if j < len(cmd) && (cmd[j] == '[' || cmd[j] == ':') {
				isUse = false
			}
		case f >= 2 && cmd[f-2:f] == "${" && (f < 3 || cmd[f-3] != '$') && j < len(cmd) && cmd[j] == '}':
			start, end, isUse = f-2, j+1, true
		}
		// A name that is not a use, here or in any other form, is left
		// to assignCodePlain, which reads the words with the values in
		// place; a "$" that starts no use is caught below.
		switch {
		case !isUse:
		case single:
			delete(values, name)
			dropped[name] = true
		case values[name].kind != assignKindLiteral && !freeUseStartsWord(cmd, start):
			delete(values, name)
			dropped[name] = true
		default:
			uses = append(uses, use{start, end, name, double})
		}
		i = j - 1
	}
	if single || double || bodyEnd >= 0 {
		return none, false
	}
	// Every other expansion stays unknown text: it could hold a name or a
	// command, so the command is checked as written. A trap action is
	// read as code: a "$" in it is expanded when it runs.
	starts := map[int]bool{}
	for _, u := range uses {
		if _, tracked := values[u.name]; tracked {
			starts[u.start] = true
		}
	}
	inBody := func(i int) bool {
		for _, b := range bodies {
			if i >= b[0] && i < b[1] {
				return true
			}
		}
		return false
	}
	single = false
	for i := 0; i < len(cmd); i++ {
		if e, ok := spans[i]; ok {
			i = e - 1
			continue
		}
		switch c := cmd[i]; {
		case c == '\'' && !double:
			single = !single
		case c == '"' && !single:
			double = !double
		case c == '$' && (!single || inBody(i)) && !starts[i]:
			return none, false
		}
	}

	var empties []string
	for name := range maybeEmpty {
		if _, tracked := values[name]; tracked {
			empties = append(empties, name)
		}
	}
	sort.Strings(empties)
	if len(empties) > assignMaxEmpty {
		return none, false
	}
	// write returns the command with each use holding its value, or
	// nothing for a name in empty, and the code after the assignments.
	write := func(empty func(string) bool) (text, code string, replaced bool) {
		var b, c strings.Builder
		last := 0
		copyTo := func(to int) {
			for last < to {
				if e, ok := spans[last]; ok && e <= to {
					b.WriteString(cmd[last:e])
					last = e
					continue
				}
				b.WriteByte(cmd[last])
				c.WriteByte(cmd[last])
				last++
			}
		}
		for _, u := range uses {
			v, tracked := values[u.name]
			if !tracked {
				continue
			}
			copyTo(u.start)
			switch {
			case !empty(u.name):
				b.WriteString(v.text)
				c.WriteString(v.text)
			case !u.quoted:
				// An empty quoted word keeps the place of the use, so
				// `> $S` stays a redirection with a target.
				b.WriteString(`""`)
				c.WriteString(`""`)
			}
			last, replaced = u.end, true
		}
		copyTo(len(cmd))
		return b.String(), c.String(), replaced
	}
	literal, code, replaced := write(func(string) bool { return false })
	if !replaced {
		return none, false
	}
	if !assignCodePlain(code, values, 0) {
		return none, false
	}
	out := assignReading{texts: []string{literal}}
	seen := map[string]bool{literal: true}
	add := func(text string) {
		if !seen[text] {
			seen[text] = true
			out.texts = append(out.texts, text)
		}
	}
	for mask := 1; mask < 1<<len(empties); mask++ {
		set := map[string]bool{}
		for k, name := range empties {
			if mask&(1<<k) != 0 {
				set[name] = true
			}
		}
		text, _, _ := write(func(name string) bool { return set[name] })
		add(text)
	}
	empty, _, _ := write(func(string) bool { return true })
	// The empty reading is the last text, also when it equals another.
	if empty != literal {
		delete(seen, empty)
		for k, t := range out.texts {
			if t == empty {
				out.texts = append(out.texts[:k], out.texts[k+1:]...)
				break
			}
		}
	}
	out.texts = append(out.texts, empty)
	for _, u := range uses {
		if v, tracked := values[u.name]; tracked && v.kind != assignKindLiteral {
			out.fresh = append(out.fresh, assignFresh{v.dir, v.pattern})
		}
	}
	return out, true
}

// assignMaxEmpty is the most names that can be empty when used. Each one
// doubles the readings.
const assignMaxEmpty = 3

// The kinds of assignValue.
const (
	assignKindLiteral = iota
	assignKindPid
	assignKindMktemp
)

// assignValue is the value of one leading assignment.
type assignValue struct {
	text string // the value as the readings write it
	kind int
	// dir and pattern are as in assignFresh, for a value that is not
	// literal.
	dir, pattern string
}

// assignHeadName matches the start of a leading assignment.
var assignHeadName = lazyRegexp(`^[ \t\n]*([A-Za-z_][A-Za-z0-9_]*)=`)

// assignHeadEnd matches the end of a leading assignment. The end of the
// text counts: a trap action set before it reads the value at exit.
var assignHeadEnd = lazyRegexp(`^[ \t]*(?:;|\n|&&|$)`)

// assignHeadTrap matches a trap command with a single-quoted action and
// plain signal names, ended as an assignment is.
var assignHeadTrap = lazyRegexp(`^[ \t\n]*trap[ \t]+(?:--[ \t]+)?'[^']*'(?:[ \t]+[A-Za-z0-9_]+)+[ \t]*(?:;|\n|&&)`)

// assignLiteralChars are the characters of a literal value.
const assignLiteralChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./+:@%,-"

// assignHeadValue reads the value at the start of s, the text after
// NAME=. cmd is the whole command. n is the length of the value.
func assignHeadValue(s, cmd string, subst bool) (v assignValue, n int, ok bool) {
	quoted := strings.HasPrefix(s, `"`)
	body := s
	if quoted {
		body = s[1:]
	}
	if strings.HasPrefix(body, "$(") {
		if !subst {
			return v, 0, false
		}
		end := strings.IndexByte(body, ')')
		if end < 0 {
			return v, 0, false
		}
		n = end + 1
		if quoted {
			if !strings.HasPrefix(body[n:], `"`) {
				return v, 0, false
			}
			n += 2
		}
		v, ok = assignMktemp(body[2:end], cmd)
		return v, n, ok
	}
	var text, pat strings.Builder
	pieces, slash, i := 0, -1, 0
scan:
	for i < len(body) {
		c := body[i]
		switch {
		case strings.HasPrefix(body[i:], "$$"):
			i += 2
		case strings.HasPrefix(body[i:], "${RANDOM}"):
			i += len("${RANDOM}")
		case strings.HasPrefix(body[i:], "$RANDOM") && (i+7 == len(body) || !isNameChar(body[i+7])):
			i += len("$RANDOM")
		case strings.IndexByte(assignLiteralChars, c) >= 0 || c == '~' && assignTildeLiteral(body, i):
			if c == '/' {
				if pieces > 0 {
					return v, 0, false
				}
				slash = text.Len()
				pat.Reset()
			} else {
				pat.WriteByte(c)
			}
			text.WriteByte(c)
			i++
			continue
		default:
			break scan
		}
		pieces++
		text.WriteString("0")
		pat.WriteString("*")
	}
	n = i
	if quoted {
		if !strings.HasPrefix(body[i:], `"`) {
			return v, 0, false
		}
		n += 2
	}
	if text.Len() == 0 {
		return v, 0, false
	}
	v.text = text.String()
	if pieces == 0 {
		return v, n, true
	}
	if !assignAbsolute(v.text) {
		return v, 0, false
	}
	v.kind, v.dir, v.pattern = assignKindPid, v.text[:slash], pat.String()
	if v.dir == "" || v.dir == volumeNameOf(v.text) {
		v.dir += "/"
	}
	return v, n, true
}

// assignTildeLiteral reports whether the tilde at body[i] of a value is
// plain text. Bash and zsh expand a tilde in an assignment at the start of
// the value or after a colon (D=~/x, P=/a:~/b). Elsewhere it is part of the
// name: Windows gives a long name a short form with one
// (C:/Users/RUNNER~1), and a value with one was left unresolved, so "$D/x"
// read as a word the check cannot read. A tilde at the start or after a
// colon stays unresolved in double quotes too: the reading puts the value
// in place of each use, where a leading tilde reads as the home directory,
// and under zsh's GLOB_SUBST the shell expands it there as well.
func assignTildeLiteral(body string, i int) bool {
	return i > 0 && body[i-1] != ':'
}

// assignAbsolute reports whether a value in slash form names its place
// without the working directory: /x, or on Windows C:/x and //server/share.
// C:x is relative to the working directory of drive C.
func assignAbsolute(v string) bool {
	if strings.HasPrefix(v, "/") {
		return true
	}
	vol := volumeNameOf(v)
	return windowsVolumeWord(v) && strings.HasPrefix(v[len(vol):], "/")
}

// assignDarwinMktemp: mktemp is the program of macOS, which makes a file
// with no directory given in the per-user directory, not in TMPDIR.
var assignDarwinMktemp = runtime.GOOS == "darwin"

// assignUserTemp returns the temp directory of the user, where Git Bash
// mounts /tmp on Windows.
var assignUserTemp = os.TempDir

// assignDarwinUserTemp matches the per-user directory of macOS.
var assignDarwinUserTemp = regexp.MustCompile(`^(/private)?/var/folders/[A-Za-z0-9_+-]+/[A-Za-z0-9_+-]+/T/?$`)

// assignMktempChars are the characters of a word of $(mktemp ...).
const assignMktempChars = assignLiteralChars + "=~"

// assignMktemp reads the text of $(...) as a call of mktemp, and returns
// the path it prints with its X's as written. The GNU and BSD programs make
// the file in the same place for every form it accepts:
//
//   - no template: in $TMPDIR, or /tmp when TMPDIR is not set
//     (tmp.XXXXXXXXXX, which BSD writes with 8 X's);
//   - -p DIR, -pDIR, --tmpdir=DIR, and --tmpdir without DIR: in DIR, or in
//     $TMPDIR or /tmp when there is no DIR; the template must have no "/";
//   - -t: in $TMPDIR or /tmp (GNU reads the next word as a template, BSD as
//     a prefix);
//   - a template alone: where it says, which must be an absolute path.
//
// On macOS the forms with no directory are read only when TMPDIR is the
// per-user directory (assignDarwinUserTemp): the mktemp of macOS makes the
// file there whatever TMPDIR says.
//
// Other options (-d, -q, -u and their long forms, --suffix=S) do not move
// the file. It is not read when -t and a directory are both given (GNU
// prefers TMPDIR, BSD the directory), when the command text names TMPDIR (it
// can assign it), when TMPDIR is set but empty or not a plain absolute path,
// for a tilde after = or : in a word, for a tilde in the file name, for more
// than one template, or for any other option. A tilde elsewhere in a
// directory is part of a name (C:/Users/RUNNER~1).
func assignMktemp(inner, cmd string) (v assignValue, ok bool) {
	fields := strings.Fields(inner)
	if len(fields) == 0 || fields[0] != "mktemp" || strings.ContainsAny(inner, "\n") {
		return v, false
	}
	for _, f := range fields {
		for k := 0; k < len(f); k++ {
			if strings.IndexByte(assignMktempChars, f[k]) < 0 {
				return v, false
			}
			// A tilde inside a word is plain text (C:/Users/RUNNER~1). After
			// = or : zsh's MAGIC_EQUAL_SUBST expands it (--tmpdir=~/x,
			// --tmpdir=/a:~/b). A tilde that starts a word is read below as
			// the home directory; one right after -p is refused there.
			if f[k] == '~' && k > 0 && (f[k-1] == '=' || f[k-1] == ':') {
				return v, false
			}
		}
		if strings.HasPrefix(f, "=") {
			return v, false // zsh =cmd
		}
	}
	var templates []string
	dirSet, tflag := false, false
	dir, suffix := "", ""
	args := fields[1:]
	for k := 0; k < len(args); k++ {
		a := args[k]
		switch {
		case a == "--directory" || a == "--quiet" || a == "--dry-run":
		case strings.HasPrefix(a, "--suffix="):
			suffix = strings.TrimPrefix(a, "--suffix=")
		case a == "--tmpdir":
			dirSet = true
		case strings.HasPrefix(a, "--tmpdir="):
			dirSet, dir = true, strings.TrimPrefix(a, "--tmpdir=")
		case strings.HasPrefix(a, "--") || a == "-":
			return v, false
		case strings.HasPrefix(a, "-"):
			for p := 1; p < len(a); p++ {
				switch a[p] {
				case 'd', 'q', 'u':
				case 't':
					tflag = true
				case 'p':
					dirSet = true
					if p+1 < len(a) {
						dir = a[p+1:]
						if strings.HasPrefix(dir, "~") {
							// -p~/x: no shell expands a tilde inside a
							// word, so mktemp gets ~/x, a directory
							// named ~ in the working directory.
							return v, false
						}
					} else if k+1 < len(args) {
						k++
						dir = args[k]
					} else {
						return v, false
					}
					p = len(a)
				default:
					return v, false
				}
			}
		default:
			templates = append(templates, a)
		}
	}
	if len(templates) > 1 || (tflag && dirSet) || strings.Contains(suffix, "/") {
		return v, false
	}
	name := "tmp.XXXXXXXXXX"
	if len(templates) == 1 {
		name = templates[0]
	}
	fromEnv := false // TMPDIR is text the shell does not expand
	switch {
	case tflag || dirSet || len(templates) == 0:
		if strings.Contains(name, "/") {
			return v, false
		}
		if dir == "" {
			// GNU and FreeBSD read TMPDIR here. A text that names it can
			// assign it.
			if strings.Contains(cmd, "TMPDIR") {
				return v, false
			}
			env, set := os.LookupEnv("TMPDIR")
			// The mktemp of macOS takes the per-user directory
			// _CS_DARWIN_USER_TEMP_DIR (/var/folders/xx/yyyy/T/) and reads
			// TMPDIR only when that is not available. GNU mktemp, which
			// can come first in PATH, reads TMPDIR. The two agree when
			// TMPDIR is that directory, as launchd sets it.
			if assignDarwinMktemp && (!set || !assignDarwinUserTemp.MatchString(env)) {
				return v, false
			}
			dir = "/tmp"
			switch {
			case set:
				dir, fromEnv = env, true
				if netWindows {
					dir = filepath.ToSlash(env)
				}
			case netWindows:
				// Git Bash and MSYS2 mount /tmp on the temp directory of
				// the user (usertemp), the one os.TempDir reads. The
				// mount is fixed when the first shell starts: a command
				// that sets TEMP or TMP does not move it.
				dir, fromEnv = filepath.ToSlash(assignUserTemp()), true
			}
		}
	default:
		cut := strings.LastIndexByte(name, '/')
		if cut < 0 {
			return v, false // relative to the working directory
		}
		dir, name = name[:cut], name[cut+1:]
		if dir == "" {
			dir = "/"
		}
	}
	if !fromEnv && (dir == "~" || strings.HasPrefix(dir, "~/")) {
		home, err := shellHomeDir()
		if err != nil || home == "" {
			return v, false
		}
		dir = home + dir[1:]
	}
	name += suffix
	if name == "" || name == "." || name == ".." || strings.Contains(name, "~") {
		return v, false
	}
	// A tilde left in the directory is part of a name: one that started a
	// word was read as the home directory above or made the path relative
	// (~user/x), which assignAbsolute refuses.
	if !assignAbsolute(dir) || strings.Trim(dir, assignLiteralChars+"~") != "" {
		return v, false
	}
	vol := ""
	if netWindows {
		vol = volumeNameOf(dir)
	}
	dir = vol + path.Clean(dir[len(vol):])
	v.kind, v.dir = assignKindMktemp, dir
	v.text = strings.TrimSuffix(dir, "/") + "/" + name
	return v, true
}

// assignTrapBodyAt reports whether the single quote at i opens the action
// of a trap command: `trap 'ACTION' ...` or `trap -- 'ACTION' ...` at the
// start of a command, the quoted text a whole word.
func assignTrapBodyAt(cmd string, i int) bool {
	blank := func(c byte) bool { return c == ' ' || c == '\t' }
	k := i
	for k > 0 && blank(cmd[k-1]) {
		k--
	}
	if k == i {
		return false
	}
	if k >= 3 && cmd[k-2:k] == "--" && blank(cmd[k-3]) {
		k -= 2
		for k > 0 && blank(cmd[k-1]) {
			k--
		}
	}
	if k < 4 || cmd[k-4:k] != "trap" {
		return false
	}
	k -= 4
	for k > 0 && blank(cmd[k-1]) {
		k--
	}
	if k > 0 {
		if strings.IndexByte(";&|\n(", cmd[k-1]) < 0 {
			return false
		}
		// >&trap and <&trap name a file, not a command.
		if cmd[k-1] == '&' && k >= 2 && (cmd[k-2] == '>' || cmd[k-2] == '<') {
			return false
		}
	}
	end := strings.IndexByte(cmd[i+1:], '\'')
	if end < 0 {
		return false
	}
	after := i + 1 + end + 1
	return after == len(cmd) || strings.IndexByte(" \t\n;&|)", cmd[after]) >= 0
}

// assignCodePlain reports whether no command of text, read with the values
// in place, can give a resolved name a new value or run text the function
// does not see. A program outside the shell cannot change a name of the
// shell, so the arguments of such a program are not read, unless one could
// run code in the shell (a zsh glob qualifier). Every other word is read by
// assignWordPlain: the words before the program (assignments, reserved
// words), the program, the arguments of a shell builtin or keyword, and
// redirection targets that are not plain. The action of a trap command is
// read as code. It is false when text holds "{" outside quotes, which a
// shell can expand to several words.
func assignCodePlain(text string, values map[string]assignValue, depth int) bool {
	if depth > 2 || unquotedBrace(text) {
		return false
	}
	return assignTokensPlain(tokenizeShellZsh(text), values, depth)
}

// unquotedBrace reports whether s holds "{" outside quotes.
func unquotedBrace(s string) bool {
	double := false
	for i := 0; i < len(s); i++ {
		if !double {
			if next, ok := skipShellQuote(s, i); ok {
				i = next - 1
				continue
			}
		}
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '"':
			double = !double
		case c == '{' && !double:
			return true
		}
	}
	return false
}

// assignTokensPlain is assignCodePlain for text already split into tokens,
// without the check for "{": a caller that has only the tokens checks the
// raw text of each word with unquotedBrace.
func assignTokensPlain(toks []shellToken, values map[string]assignValue, depth int) bool {
	for _, seg := range splitShellSegments(toks) {
		var words []shellToken
		operand := false
		for _, t := range seg {
			switch {
			case operand && t.kind == tokWord:
				operand = false
				if !assignArgHarmless(t) && !assignWordPlain(t, values) {
					return false
				}
			case isRedirKind(t.kind):
				operand = true
			case t.kind == tokWord:
				words = append(words, t)
			}
		}
		i := 0
		for i < len(words) && (isAssignmentWord(words[i]) || (words[i].raw == words[i].value && shellPrefixWords[words[i].value])) {
			if !assignWordPlain(words[i], values) {
				return false
			}
			i++
		}
		if i == len(words) {
			continue
		}
		prog, args := words[i], words[i+1:]
		// trap is in assignRunsWords; its action is read below.
		if prog.value != "trap" && !assignWordPlain(prog, values) {
			return false
		}
		switch name := prog.value; {
		case name == "trap":
			if len(args) > 0 && args[0].value == "--" {
				args = args[1:]
			}
			if len(args) > 0 && !strings.HasPrefix(args[0].value, "-") {
				action := args[0]
				if action.unresolved || strings.Contains(action.value, "$") || unquotedHazards(action.value) ||
					!assignCodePlain(action.value, values, depth+1) {
					return false
				}
				args = args[1:]
			}
		case name == "[[":
			// [[ ]] assigns only in arithmetic: [[ 1 -eq n=5 ]].
			arith := false
			for _, a := range args {
				switch a.value {
				case "-eq", "-ne", "-lt", "-le", "-gt", "-ge":
					arith = true
				}
			}
			if !arith {
				args = assignHarmlessOnly(args)
			}
		case assignHarmlessBuiltins[name] || !assignShellWords[name]:
			args = assignHarmlessOnly(args)
		}
		for _, a := range args {
			if !assignWordPlain(a, values) {
				return false
			}
		}
	}
	return true
}

// assignHarmlessOnly returns the words of args that assignArgHarmless does
// not clear.
func assignHarmlessOnly(args []shellToken) []shellToken {
	var out []shellToken
	for _, a := range args {
		if !assignArgHarmless(a) {
			out = append(out, a)
		}
	}
	return out
}

// assignArgHarmless reports whether an argument cannot run code in the
// shell that expands it: no expansion, and no parenthesis, brace, "<", ">"
// or "!" outside quotes (a zsh glob qualifier *(e:...:) runs code).
func assignArgHarmless(t shellToken) bool {
	if t.unresolved {
		return false
	}
	double := false
	for i := 0; i < len(t.raw); i++ {
		if !double {
			if next, ok := skipShellQuote(t.raw, i); ok {
				if t.raw[i] == '$' {
					return false
				}
				i = next - 1
				continue
			}
		}
		c := t.raw[i]
		switch {
		case c == '"':
			double = !double
		case c == '$' || c == '`' || c == '\\':
			return false
		case !double && strings.IndexByte("(){}<>!", c) >= 0:
			return false
		}
	}
	return true
}

// assignWordPlain reports whether a word, read with its quotes removed and
// the values in place, cannot name a resolved name for a command that
// assigns one, and does not run text. It is false when the word:
//
//   - is a command that runs a string or a file in the current shell, or
//     changes how the shell reads words (assignRunsWords);
//   - holds a resolved name as a whole identifier, however the word was put
//     together (S”X, a value of another name), so printf -v, read, declare
//     and their kind cannot name it;
//   - is an option that ends with a resolved name: read -rad, printf -vf
//     and wait -pf assign the name attached to the option;
//   - holds a glob character and no "/": such a word can expand to a file
//     name that is a resolved name or a command. With a "/" every result
//     is a path, which is neither.
func assignWordPlain(t shellToken, values map[string]assignValue) bool {
	w := t.value
	if t.unresolved || assignRunsWords[w] {
		return false
	}
	// A "[" alone, or "[[", is a command, not a pattern.
	if strings.ContainsAny(w, "*?[") && !strings.Contains(w, "/") && w != "[" && w != "[[" {
		return false
	}
	for i := 0; i < len(w); i++ {
		if !isNameStart(w[i]) || (i > 0 && isNameChar(w[i-1])) {
			continue
		}
		j := i
		for j < len(w) && isNameChar(w[j]) {
			j++
		}
		if _, tracked := values[w[i:j]]; tracked {
			return false
		}
		i = j - 1
	}
	if strings.HasPrefix(w, "-") || strings.HasPrefix(w, "+") {
		for name := range values {
			if len(w) > len(name) && strings.HasSuffix(w, name) {
				return false
			}
		}
	}
	return true
}

// assignHarmlessBuiltins are the builtins that take no name to assign:
// their arguments are read as those of a program.
var assignHarmlessBuiltins = map[string]bool{
	"echo": true, "true": true, "false": true, ":": true, "pwd": true,
	"cd": true, "test": true, "[": true,
}

// assignShellWords are the builtins and reserved words of bash and of zsh
// with all its modules loaded, and the zsh functions that ship with it and
// assign names. A command of one of them can assign a name, so its words
// are read. The builtins of the zsh/files module (rm, mv, ln, mkdir, ...)
// are left out: like the programs they stand for, they assign no name.
var assignShellWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`! - . : [ [[ ]] { } alias autoload bg
		bind bindkey break builtin bye caller cap case cd chdir clone command
		compadd comparguments compcall compctl compdescribe compfiles compgen
		compgroups complete compopt compquote compset comptags comptry
		compvalues continue coproc declare dirs disable disown do done echo
		echotc echoti elif else emulate enable end esac eval exec exit export
		false fc fg fi float for foreach function functions getcap getln
		getopts hash help history if in integer jobs kill let limit local log
		logout mapfile nocorrect noglob pcre_compile pcre_match pcre_study popd
		print printf private pushd pushln pwd r read readarray readonly rehash
		repeat return sched select set setcap setopt shift shopt source stat
		strftime suspend syserror sysopen sysread sysseek syswrite test then
		time times trap true ttyctl type typeset ulimit umask unalias
		unfunction unhash unlimit unset unsetopt until vared wait whence where
		which while zcompile zcurses zdelattr zformat zftp zgdbmpath zgetattr
		zle zlistattr zmodload zparseopts zprof zpty zregexparse zselect
		zsetattr zsocket zstat zstyle zsystem ztcp ztie zuntie zargs zmv zcp
		zln zcalc zed nameref`) {
		m[w] = true
	}
	return m
}()

// assignWordBreaks are the characters that end a word outside quotes.
const assignWordBreaks = " \t\n;&|()}<>!"

// assignRunsWords are commands that run a string or a file in the current
// shell, or change how it reads the words that follow.
var assignRunsWords = map[string]bool{
	"eval": true, "source": true, ".": true, "trap": true, "alias": true,
	"autoload": true, "zmodload": true, "enable": true, "emulate": true,
	"setopt": true, "unsetopt": true, "shopt": true, "set": true, "fc": true,
	"builtin": true, "functions": true, "zcompile": true, "sched": true,
}

// unquotedHazards reports whether the text holds a character whose effect on
// quoting cannot be tracked: a quote that never closes, a backquote outside
// single quotes, a backslash outside single quotes, a "#" outside quotes, or
// ANSI-C and locale quoting ($'...' and $"..."), where a backslash escapes
// inside the quotes. Inside single quotes a backslash and a "#" are plain
// text, and that is the only reason a command may carry them at all here.
func unquotedHazards(cmd string) bool {
	single, double := false, false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case c == '\'' && !double:
			single = !single
		case c == '"' && !single:
			double = !double
		case single:
			// plain text: no escape, no comment, no command substitution
		case c == '`' || c == '#':
			return true
		case c == '\\':
			return true
		case c == '$' && i+1 < len(cmd) && (cmd[i+1] == '\'' || cmd[i+1] == '"'):
			return true
		}
	}
	return single || double
}

// assignRunsText matches a command that runs a string or a file in the
// current shell, where a name can be assigned out of sight.
var assignRunsText = lazyRegexp(`(^|[\s;&|(){}!])(eval|source|\.)(\s|$)`)

// ifsAssignRe matches an assignment to IFS, the character bash uses to split an
// unquoted expansion. A command that sets it can turn one tracked name into another
// at run time, so no reading taken from the text is trustworthy.
var ifsAssignRe = lazyRegexp("(^|[ \t\n;&|`(])IFS\\+?=")

// assignSpecialNames are names bash, zsh or fish read or set themselves. An
// assignment to one can fail, change another name, or change how later words
// are read, so none of them is resolved.
var assignSpecialNames = map[string]bool{
	"HOME": true, "IFS": true, "PATH": true, "PWD": true, "OLDPWD": true,
	"CDPATH": true, "ENV": true, "TMPDIR": true, "SHELL": true, "TTY": true,
	"UID": true, "EUID": true, "GID": true, "EGID": true, "PPID": true,
	"USER": true, "USERNAME": true, "LOGNAME": true, "HOST": true,
	"HOSTNAME": true, "RANDOM": true, "SECONDS": true, "LINENO": true,
	"SHELLOPTS": true, "OPTARG": true, "OPTIND": true, "REPLY": true,
	"ARGC": true, "ERRNO": true, "NULLCMD": true, "READNULLCMD": true,
	"PS1": true, "PS2": true, "PS4": true, "PROMPT": true,
	"_": true, "path": true, "cdpath": true, "fpath": true, "manpath": true,
	"mailpath": true, "module_path": true, "status": true, "argv": true,
	"pipestatus": true, "prompt": true, "psvar": true, "watch": true,
	"signals": true, "options": true, "commands": true, "functions": true,
	"aliases": true, "parameters": true, "modules": true, "history": true,
	"historywords": true, "jobdirs": true, "jobtexts": true, "jobstates": true,
	"nameddirs": true, "userdirs": true, "builtins": true, "reswords": true,
	"dirstack": true, "funcstack": true, "functrace": true,
	"funcfiletrace": true, "funcsourcetrace": true, "zsh_eval_context": true,
	"errnos": true, "sysparams": true, "langinfo": true, "terminfo": true,
	"termcap": true, "widgets": true, "keymaps": true, "galiases": true,
	"saliases": true, "usergroups": true, "patchars": true, "epochtime": true,
	"DIRSTACK": true, "GROUPS": true, "SRANDOM": true, "COLUMNS": true,
	"LINES": true, "SHLVL": true, "SAVEHIST": true, "LISTMAX": true,
	"TTYIDLE": true, "PIPESTATUS": true, "MAPFILE": true, "COPROC": true,
}

func assignSpecialName(name string) bool {
	if assignSpecialNames[name] {
		return true
	}
	upper := strings.ToUpper(name)
	for _, p := range []string{"BASH", "ZSH", "LD_", "DYLD_", "GIT_", "LC_", "FUNC", "HIST", "COMP", "ZLE", "KEY", "PROMPT", "PS", "fish_", "FISH", "EPOCH", "MAIL", "TRY_BLOCK"} {
		if strings.HasPrefix(upper, strings.ToUpper(p)) {
			return true
		}
	}
	return false
}
