package engine

import (
	"regexp"
	"strings"
)

// leadingAssignReadings reads a command that starts with literal assignments
// and uses them later:
//
//	S=/tmp/out; make > $S/build.log
//
// Without it the redirection target is an unresolved variable and the
// protected-path check denies the command, although every part of the path is
// written in the command itself.
//
// It returns two texts. In literal, each use of a resolved name holds the
// assigned value. In empty, each use holds nothing: that is what the command
// does in a shell where the assignment has no effect (PowerShell reads
// "S=/tmp/out" as a command name; a read-only name keeps no new value). A
// caller that guards a path checks both and takes the stricter answer.
//
// ok is false, and the command must be checked as written, unless every one
// of these holds. They are deliberately narrow: a use the function is not
// sure about stays unresolved, which the callers treat as before.
//
//   - The assignments are the first commands of the text, each of the form
//     NAME=value or NAME="value" and ended by ";", a newline or "&&". The
//     value holds only letters, digits and _ . / + : @ % , -, so it has no
//     expansion, no glob, no tilde and no space.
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
//     names, and no word can name one of them or run hidden text
//     (assignWordsPlain).
//   - A name is assigned once, is not a name a shell gives a meaning to, and
//     appears after the assignments only as $NAME or ${NAME}, outside single
//     quotes, not followed by "[" or ":" (zsh subscripts and modifiers). Any
//     other appearance (read NAME, NAME+=x, unset NAME, ${NAME:-x}, a use in
//     single quotes that a child shell would expand to nothing) leaves that
//     name unresolved.
func leadingAssignReadings(cmd string) (literal, empty string, ok bool) {
	if unquotedHazards(cmd) {
		return "", "", false
	}
	for _, bad := range []string{"$(", "<<", "<(", ">("} {
		if strings.Contains(cmd, bad) {
			return "", "", false
		}
	}
	if assignRunsText.MatchString(cmd) {
		return "", "", false
	}
	// An IFS assignment anywhere in the command can split an unquoted $NAME at run
	// time into the name of a variable that was never assigned, so a later
	// "printf -v $NAME" rebinds the name the reading rests on. The reading is
	// dropped, and a write through that name is judged unresolved.
	if ifsAssignRe.MatchString(cmd) {
		return "", "", false
	}
	values := map[string]string{}
	dropped := map[string]bool{}
	rest := cmd
	for {
		m := assignLeading.FindStringSubmatch(rest)
		if m == nil {
			break
		}
		name, value := m[1], m[2]
		if m[3] != "" {
			value = m[3]
		}
		if _, seen := values[name]; seen || dropped[name] || assignSpecialName(name) {
			delete(values, name)
			dropped[name] = true
		} else {
			values[name] = value
		}
		rest = rest[len(m[0]):]
	}
	if len(values) == 0 {
		return "", "", false
	}
	head := cmd[:len(cmd)-len(rest)]

	type use struct {
		start, end int
		name       string
		quoted     bool
	}
	var uses []use
	single, double := false, false
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		switch {
		case c == '\'' && !double:
			single = !single
			continue
		case c == '"' && !single:
			double = !double
			continue
		}
		if !isNameStart(c) || (i > 0 && isNameChar(rest[i-1])) {
			continue
		}
		j := i
		for j < len(rest) && isNameChar(rest[j]) {
			j++
		}
		name := rest[i:j]
		if _, tracked := values[name]; !tracked {
			i = j - 1
			continue
		}
		start, end, isUse := i, j, false
		switch {
		case i >= 1 && rest[i-1] == '$' && (i < 2 || rest[i-2] != '$'):
			start, isUse = i-1, true
			if j < len(rest) && (rest[j] == '[' || rest[j] == ':') {
				isUse = false
			}
		case i >= 2 && rest[i-2:i] == "${" && (i < 3 || rest[i-3] != '$') && j < len(rest) && rest[j] == '}':
			start, end, isUse = i-2, j+1, true
		}
		if !isUse || single {
			delete(values, name)
			dropped[name] = true
		} else {
			uses = append(uses, use{start, end, name, double})
		}
		i = j - 1
	}
	if single || double {
		return "", "", false
	}
	// Every other expansion stays unknown text: it could hold a name or a
	// command, so the command is checked as written.
	starts := map[int]bool{}
	for _, u := range uses {
		if _, tracked := values[u.name]; tracked {
			starts[u.start] = true
		}
	}
	single = false
	for i := 0; i < len(rest); i++ {
		switch c := rest[i]; {
		case c == '\'' && !double:
			single = !single
		case c == '"' && !single:
			double = !double
		case c == '$' && !single && !starts[i]:
			return "", "", false
		}
	}

	var lit, emp strings.Builder
	lit.WriteString(head)
	emp.WriteString(head)
	last, replaced := 0, false
	for _, u := range uses {
		value, tracked := values[u.name]
		if !tracked {
			continue
		}
		lit.WriteString(rest[last:u.start])
		emp.WriteString(rest[last:u.start])
		lit.WriteString(value)
		if !u.quoted {
			// An empty quoted word keeps the place of the use, so
			// `> $S` stays a redirection with a target.
			emp.WriteString(`""`)
		}
		last, replaced = u.end, true
	}
	if !replaced {
		return "", "", false
	}
	lit.WriteString(rest[last:])
	emp.WriteString(rest[last:])
	if !assignWordsPlain(lit.String()[len(head):], values) {
		return "", "", false
	}
	return lit.String(), emp.String(), true
}

// assignWordsPlain reports whether no word of text, read with its quotes
// removed and the values in place, can give a tracked name a new value out of
// sight. It is false when a word:
//
//   - is a command that runs a string or a file in the current shell, or
//     changes how the shell reads words (assignRunsWords);
//   - holds a tracked name as a whole identifier, however the word was put
//     together (S”X, a value of another name), so printf -v, read, declare
//     and their kind cannot name it;
//   - holds a glob character and no "/": such a word can expand to a file
//     name that is a tracked name or a command. With a "/" every result is
//     a path, which is neither.
//
// It is also false when text holds "{" outside quotes, which a shell can
// expand to several words.
func assignWordsPlain(text string, values map[string]string) bool {
	var word strings.Builder
	inWord := false
	plain := true
	flush := func() {
		if !inWord {
			return
		}
		w := word.String()
		word.Reset()
		inWord = false
		if assignRunsWords[w] {
			plain = false
		}
		if strings.ContainsAny(w, "*?[") && !strings.Contains(w, "/") {
			plain = false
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
				plain = false
			}
			i = j - 1
		}
	}
	single, double := false, false
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\'' && !double:
			single, inWord = !single, true
		case c == '"' && !single:
			double, inWord = !double, true
		case !single && !double && c == '{':
			return false
		case !single && !double && strings.IndexByte(assignWordBreaks, c) >= 0:
			flush()
		default:
			word.WriteByte(c)
			inWord = true
		}
	}
	flush()
	return plain
}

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

// assignLeading matches one leading literal assignment and its terminator.
var assignLeading = regexp.MustCompile(`^[ \t\n]*([A-Za-z_][A-Za-z0-9_]*)=(?:([A-Za-z0-9_./+:@%,-]+)|"([A-Za-z0-9_./+:@%,-]+)")[ \t]*(?:;|\n|&&)`)

// assignRunsText matches a command that runs a string or a file in the
// current shell, where a name can be assigned out of sight.
var assignRunsText = regexp.MustCompile(`(^|[\s;&|(){}!])(eval|source|\.)(\s|$)`)

// ifsAssignRe matches an assignment to IFS, the character bash uses to split an
// unquoted expansion. A command that sets it can turn one tracked name into another
// at run time, so no reading taken from the text is trustworthy.
var ifsAssignRe = regexp.MustCompile("(^|[ \t\n;&|`(])IFS\\+?=")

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
