package engine

import (
	"strings"
)

// Fetched text and the programs that read it. Text a download or a decoder
// made (guardStream.fetched, guardPipeIn.wordFetched) is taint: a program
// that reads it can run it. The guard denies the programs known to run what
// they read (a shell, eval, source, an interpreter reading its program from
// standard input). Every other program that reads taint is allowed only when
// it is a known data consumer: one that prints, filters, counts, hashes,
// stores or unpacks the text, and whose options as written run nothing. Any
// other program asks, so a program the guard does not know, a program name
// it cannot read and a wrapper whose options it cannot read fail closed
// instead of open.

// guardDataConsumers read text as data whatever their options, except for
// the options guardConsumes checks.
var guardDataConsumers = map[string]bool{
	"cat": true, "tac": true, "head": true, "tail": true, "wc": true, "sort": true,
	"uniq": true, "cut": true, "tr": true, "paste": true, "join": true, "fold": true,
	"fmt": true, "nl": true, "expand": true, "unexpand": true, "column": true, "rev": true,
	"comm": true, "diff": true, "cmp": true, "grep": true, "egrep": true, "fgrep": true,
	"rg": true, "ag": true, "ack": true, "jq": true, "yq": true, "gojq": true, "jaq": true,
	"xq": true, "tee": true, "sha1sum": true, "sha224sum": true, "sha256sum": true,
	"sha384sum": true, "sha512sum": true, "md5sum": true, "md5": true, "b2sum": true,
	"b3sum": true, "cksum": true, "sum": true, "shasum": true, "base64": true,
	"base32": true, "basenc": true, "xxd": true, "od": true, "hexdump": true, "hd": true,
	"strings": true, "iconv": true, "less": true, "more": true, "pv": true, "gpg": true,
	"gpg2": true, "openssl": true, "unzip": true, "cpio": true, "file": true,
	"tar": true, "bsdtar": true, "echo": true, "printf": true, "read": true,
	"mapfile": true, "readarray": true, "export": true, "local": true, "declare": true,
	"typeset": true, "readonly": true, "true": true, "false": true, ":": true,
	"test": true, "[": true, "[[": true, "basename": true, "dirname": true,
	"realpath": true, "readlink": true, "sponge": true, "xmllint": true,
	"pbcopy": true, "xclip": true, "xsel": true, "wl-copy": true, "awk": true,
	"gawk": true, "mawk": true, "nawk": true, "sed": true, "gsed": true,
}

// guardConsumes reports whether prog, run with args, reads fetched text as
// data only (guardDataConsumers), with the options that make a consumer run
// a program or evaluate the text read as exceptions.
func guardConsumes(prog string, args []shellToken, in guardPipeIn) bool {
	vals := wordValues(args)
	switch prog {
	case "sort":
		return !sortRunsProgram(vals) // --compress-program=PROG
	case "tar", "bsdtar":
		return !guardTarRuns(vals)
	case "rg":
		return !anyHasPrefix(vals, "--pre") // --pre COMMAND runs per file
	case "wget":
		return !anyHasPrefix(vals, "--use-askpass") // runs the program it names
	case "openssl":
		// With no command openssl reads its commands from standard input.
		return len(vals) > 0
	case "awk", "gawk", "mawk", "nawk":
		return guardAwkPlain(args)
	case "sed", "gsed":
		return guardSedPlain(args)
	case "printf":
		// printf -v NAME: a fetched NAME is an array subscript bash
		// evaluates as arithmetic.
		for k, a := range args {
			if (a.value == "-v" && k+1 < len(args) && in.wordFetched(args[k+1])) ||
				strings.HasPrefix(a.value, "-v") && len(a.value) > 2 && in.wordFetched(a) {
				return false
			}
		}
	case "mapfile", "readarray":
		// -C CALLBACK runs a command with each chunk read.
		for _, a := range vals {
			if strings.HasPrefix(a, "-") && strings.Contains(a, "C") {
				return false
			}
		}
	case "declare", "typeset", "local", "export", "readonly":
		// -i evaluates each value as arithmetic, which runs the
		// substitutions in a fetched a[$(cmd)].
		for _, a := range vals {
			if strings.HasPrefix(a, "-") && !strings.Contains(a, "=") && strings.Contains(a, "i") {
				return false
			}
		}
	case "test", "[", "[[":
		// The operands of -eq and the others, and of -v, are evaluated
		// as arithmetic or as a subscript.
		for _, a := range vals {
			if arithTestOp(a) || a == "-v" {
				return false
			}
		}
	}
	return guardDataConsumers[prog] || guardDecompressors[prog] || guardCompressors[prog] || guardDownloaders[prog]
}

// guardTarRuns reports a tar option that runs a program: --to-command,
// -I/--use-compress-program, --checkpoint-action, -F/--info-script,
// --new-volume-script, --rsh-command.
func guardTarRuns(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		switch {
		case a == "-I" || a == "-F" || strings.HasPrefix(a, "-I") && !strings.HasPrefix(a, "--"):
			return true
		}
		for _, o := range []string{"--to-command", "--use-compress-program", "--checkpoint-action",
			"--info-script", "--new-volume-script", "--rsh-command"} {
			if strings.HasPrefix(a, o) {
				return true
			}
		}
	}
	return false
}

// guardAwkPlain reports whether an awk call runs only its program text as
// written and that text starts no command: no system(), no pipe to or
// from a command, no program file and no extension.
func guardAwkPlain(args []shellToken) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		v := a.value
		switch {
		case v == "--":
			i++
		case v == "-F" || v == "-v":
			i++
			continue
		case strings.HasPrefix(v, "-F") || strings.HasPrefix(v, "-v"):
			continue
		case strings.HasPrefix(v, "-"):
			return false // -f FILE, -E, -i, -l, --exec and the rest
		}
		if i >= len(args) || args[i].unresolved {
			return false
		}
		prog := strings.ReplaceAll(args[i].value, "||", "")
		return !strings.Contains(prog, "system") && !strings.Contains(prog, "|") && !strings.Contains(prog, "@load")
	}
	return false
}

// guardSedPlain reports whether a sed call runs only scripts it can read,
// and none of them runs a command (sedRunsCommand).
func guardSedPlain(args []shellToken) bool {
	var scripts []shellToken
	sandbox := false
	for i := 0; i < len(args); i++ {
		v := args[i].value
		switch {
		case v == "--sandbox":
			sandbox = true
		case v == "-e" || v == "--expression":
			if i+1 >= len(args) {
				return false
			}
			scripts = append(scripts, args[i+1])
			i++
		case strings.HasPrefix(v, "--expression="):
			w := args[i]
			w.value = strings.TrimPrefix(v, "--expression=")
			scripts = append(scripts, w)
		case strings.HasPrefix(v, "--file"):
			return false // a script file
		case strings.HasPrefix(v, "-i") || v == "--line-length":
			// -i[SUFFIX] edits in place; --line-length N.
			if v == "--line-length" {
				i++
			}
		case strings.HasPrefix(v, "-") && !strings.HasPrefix(v, "--") && len(v) > 1:
			// A cluster: -n, -E, -ne SCRIPT, -eSCRIPT, -f FILE, -l N.
		cluster:
			for k := 1; k < len(v); k++ {
				switch v[k] {
				case 'f':
					return false
				case 'e', 'l':
					if k+1 < len(v) {
						if v[k] == 'e' {
							w := args[i]
							w.value = v[k+1:]
							scripts = append(scripts, w)
						}
						break cluster
					}
					if i+1 >= len(args) {
						return false
					}
					i++
					if v[k] == 'e' {
						scripts = append(scripts, args[i])
					}
					break cluster
				}
			}
		case strings.HasPrefix(v, "-") && v != "-":
		default:
			if len(scripts) == 0 {
				scripts = append(scripts, args[i])
			}
			i = len(args)
		}
	}
	if len(scripts) == 0 {
		return false
	}
	for _, s := range scripts {
		if s.unresolved || !sandbox && sedRunsCommand(s.value) {
			return false
		}
	}
	return true
}

// sedRunsCommand reports whether a sed script has the GNU e command or the
// e flag of s, which run text as a shell command. A script it cannot parse
// counts as running one.
func sedRunsCommand(script string) bool {
	s := script
	i := 0
	skipRe := func(delim byte) bool {
		for i < len(s) && s[i] != delim {
			if s[i] == '\\' && i+1 < len(s) {
				i += 2
				continue
			}
			if s[i] == '\n' {
				return false
			}
			i++
		}
		if i >= len(s) {
			return false
		}
		i++
		return true
	}
	toLineEnd := func(semi bool) {
		for i < len(s) && s[i] != '\n' && !(semi && (s[i] == ';' || s[i] == '}')) {
			i++
		}
	}
	for i < len(s) {
		for i < len(s) && strings.IndexByte(" \t\n;", s[i]) >= 0 {
			i++
		}
		if i >= len(s) {
			return false
		}
		// The address: lines, $, /RE/ or \cREc, first~step, a range, !.
		for i < len(s) {
			c := s[i]
			switch {
			case c >= '0' && c <= '9' || c == '$' || c == ',' || c == '~' || c == '+' || c == ' ' || c == '\t' || c == '!':
				i++
			case c == '/':
				i++
				if !skipRe('/') {
					return true
				}
				for i < len(s) && (s[i] == 'I' || s[i] == 'M') {
					i++
				}
			case c == '\\':
				if i+1 >= len(s) {
					return true
				}
				d := s[i+1]
				i += 2
				if !skipRe(d) {
					return true
				}
				for i < len(s) && (s[i] == 'I' || s[i] == 'M') {
					i++
				}
			default:
				goto cmd
			}
		}
		return false
	cmd:
		c := s[i]
		i++
		switch c {
		case 'e':
			return true
		case 's', 'y':
			if i >= len(s) || s[i] == '\\' || s[i] == '\n' {
				return true
			}
			d := s[i]
			i++
			if !skipRe(d) || !skipRe(d) {
				return true
			}
			if c == 'y' {
				continue
			}
			for i < len(s) && strings.IndexByte("gpiImMe0123456789w", s[i]) >= 0 {
				switch s[i] {
				case 'e':
					return true
				case 'w':
					toLineEnd(false) // the file name runs to the end of the line
					continue
				}
				i++
			}
		case '{', '}', '=', 'd', 'D', 'g', 'G', 'h', 'H', 'n', 'N', 'p', 'P', 'x', 'z', 'F':
		case 'q', 'Q', 'l', 'L':
			for i < len(s) && (s[i] == ' ' || s[i] >= '0' && s[i] <= '9') {
				i++
			}
		case 'b', 't', 'T', ':':
			toLineEnd(true)
		case 'a', 'i', 'c', 'r', 'R', 'w', 'W', 'v':
			toLineEnd(false)
		case '#':
			toLineEnd(false)
		default:
			return true
		}
	}
	return false
}

// guardRuns checks the texts a command runs (wrapperRuns, commandRuns) with
// the command's standard input: a fetched text is denied, a shell that reads
// standard input is checked as a shell, and a text the guard can read is
// checked as commands.
func guardRuns(runs []shellRun, cwd string, depth int, in guardPipeIn, res *guardResult) {
	for _, run := range runs {
		switch {
		case run.stdin:
			guardStdinText(in, cwd, depth, res)
		case in.anyFetched(run.src):
			res.raise(guardDeny, "the command runs text that a download or a decoder produces")
		case strings.TrimSpace(run.text) == "":
			if run.unread {
				res.raise(guardAsk, run.what+" runs text the guard cannot read")
			}
		default:
			// The program an option names reads the command's input
			// files (split --filter=sh A.SH): a file a download wrote is
			// fetched text on its standard input.
			stream := in.stream()
			if len(run.reads) > 0 && !stream.fetched && in.names.inputFetched(run.reads, cwd) {
				stream = guardStream{piped: true, fetched: true}
			}
			r := guardTextIn(run.text, cwd, depth+1, stream, in.vars, in.names)
			res.raise(r.verdict, r.reason)
		}
	}
}
