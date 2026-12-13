package engine

import (
	"regexp"
	"strings"
)

// Readers for the values of program options that run a command: strace
// -o '|CMD' and the commands of the sqlite3 shell.

// straceOutputTexts reads a strace -o/--output value: one that starts with
// "|" or "!" is a command strace pipes the trace into (strace(1)); any
// other value is a file. A value whose first character comes from an
// expansion the guard cannot read is read as a file.
func straceOutputTexts(ws []string) ([]string, bool) {
	v := ws[0]
	if v != "" && (v[0] == '|' || v[0] == '!') {
		return []string{v[1:]}, true
	}
	return nil, true
}

// sqliteCodeRe finds the SQL functions of the sqlite3 shell that run or
// load code: edit(TEXT, EDITOR) runs EDITOR, load_extension loads a
// library.
var sqliteCodeRe = regexp.MustCompile(`(?i)\b(edit|load_extension)\s*\(`)

// sqliteFileOpts are the options of .import and .output that take a value,
// which may start with "|" without being a command (.import --colsep |).
var sqliteFileOpts = map[string]bool{"--colsep": true, "--rowsep": true, "--schema": true, "--skip": true,
	"--esc": true, "--qesc": true, "--error-prefix": true}

// sqliteTexts reads one command of the sqlite3 shell, given with -cmd or
// after the database (sqlite3 DB COMMAND…), for the commands it runs. A
// word that starts with "." is a dot-command: .shell and .system run their
// arguments with a shell; .once, .output, .import and .read with a FILE
// that starts with "|" run the rest of FILE as a command (the output .read
// reads is run as more commands, which the guard cannot read); .load loads
// a library. Any other word is SQL, which runs a command only through
// edit() and load_extension().
func sqliteTexts(ws []string) ([]string, bool) {
	v := strings.TrimLeft(ws[0], " \t\r\n")
	if !strings.HasPrefix(v, ".") {
		return nil, !sqliteCodeRe.MatchString(v)
	}
	args := sqliteDotArgs(v[1:])
	if len(args) == 0 {
		return nil, true
	}
	cmd := args[0]
	if strings.Contains(cmd, wrapperMark) {
		return nil, false
	}
	// The shell accepts a dot-command abbreviated to a prefix of its name.
	is := func(name string, least int) bool {
		return len(cmd) >= least && strings.HasPrefix(name, cmd)
	}
	switch {
	case is("shell", 2) || is("system", 2):
		// The shell joins the arguments with spaces and puts double quotes
		// around one that holds a space.
		parts := make([]string, 0, len(args)-1)
		for _, a := range args[1:] {
			if strings.Contains(a, " ") {
				a = `"` + a + `"`
			}
			parts = append(parts, a)
		}
		return []string{strings.Join(parts, " ")}, true
	case is("once", 2) || is("output", 2) || is("import", 2) || is("read", 3):
		for k := 1; k < len(args); k++ {
			a := args[k]
			switch {
			case strings.HasPrefix(a, wrapperMark):
				return nil, false
			case strings.HasPrefix(a, "|"):
				return []string{a[1:]}, !is("read", 3)
			case sqliteFileOpts[a]:
				k++
			case strings.HasPrefix(a, "-"):
			default:
				return nil, true
			}
		}
	case is("load", 3):
		return nil, false
	}
	return nil, true
}

// sqliteDotArgs splits the line of a dot-command into its arguments as the
// sqlite3 shell does: at blanks, with a quoted argument read to its closing
// quote ("…" with backslash escapes, '…' as written).
func sqliteDotArgs(line string) []string {
	var args []string
	i := 0
	for i < len(line) {
		for i < len(line) && strings.IndexByte(" \t\r\n", line[i]) >= 0 {
			i++
		}
		if i >= len(line) {
			break
		}
		var b strings.Builder
		switch q := line[i]; q {
		case '"', '\'':
			i++
			for i < len(line) && line[i] != q {
				if q == '"' && line[i] == '\\' && i+1 < len(line) {
					i++
				}
				b.WriteByte(line[i])
				i++
			}
			i++
		default:
			for i < len(line) && strings.IndexByte(" \t\r\n", line[i]) < 0 {
				b.WriteByte(line[i])
				i++
			}
		}
		args = append(args, b.String())
	}
	return args
}
