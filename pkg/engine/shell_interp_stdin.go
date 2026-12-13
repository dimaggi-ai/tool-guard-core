package engine

import (
	"slices"
	"strings"
)

// stdinInterp is an interpreter that runs the code piped to it, read with
// a reader of its language: lua, tclsh, osascript, R, julia and raku with
// no script and no code option, Rscript and swift with the operand "-",
// make with -f -, and crontab, whose table holds the commands cron runs.
// guardInlineCode reads the python, perl, ruby, node, bun, deno and php
// families.
type stdinInterp struct {
	read wrapperReader
	// code: the options whose value is code; vals: the other options that
	// take a value.
	code, vals []string
	// file: the options whose value is a script path.
	file []string
	// info: the options with which the program reads no code (crontab -l).
	info []string
	// dash: the interpreter reads standard input only for the operand "-".
	dash bool
	// permute: the operands do not end the options and do not name a
	// script (make TARGET -f -).
	permute bool
	// unknown: what the program does with input the guard cannot read,
	// for a program that keeps it to run later (crontab); "" to leave it.
	unknown string
}

var stdinInterps = map[string]stdinInterp{
	"lua":       {read: luaTexts, code: []string{"-e"}, vals: []string{"-l"}},
	"luajit":    {read: luaTexts, code: []string{"-e"}, vals: []string{"-l", "-j", "-O"}},
	"tclsh":     {read: tclScriptTexts, vals: []string{"-encoding"}},
	"wish":      {read: tclScriptTexts, vals: []string{"-encoding", "-display", "-geometry", "-name", "-class", "-colormap", "-visual", "-use"}},
	"osascript": {read: otherCodeTexts(otherLangs["osa"]), code: []string{"-e"}, vals: []string{"-l", "-s"}},
	"R":         {read: otherCodeTexts(otherLangs["r"]), code: []string{"-e"}, file: []string{"-f", "--file"}, vals: []string{"-d", "--debugger", "--encoding", "--min-vsize", "--max-vsize", "--min-nsize", "--max-nsize", "--max-ppsize"}},
	"Rscript":   {read: otherCodeTexts(otherLangs["r"]), dash: true},
	"julia":     {read: otherCodeTexts(otherLangs["julia"]), code: []string{"-e", "--eval", "-E", "--print", "-L", "--load"}, vals: []string{"-t", "--threads", "-p", "--procs", "-J", "--sysimage", "-C", "--cpu-target", "-O", "--machine-file", "-H", "--home"}},
	"raku":      {read: otherCodeTexts(otherLangs["raku"]), code: []string{"-e"}, vals: []string{"-I", "-M"}},
	"perl6":     {read: otherCodeTexts(otherLangs["raku"]), code: []string{"-e"}, vals: []string{"-I", "-M"}},
	"rakudo":    {read: otherCodeTexts(otherLangs["raku"]), code: []string{"-e"}, vals: []string{"-I", "-M"}},
	"swift":     {read: otherCodeTexts(otherLangs["swift"]), dash: true},
	"expect":    {read: tclScriptTexts, code: []string{"-c"}, file: []string{"-f"}, vals: []string{"-b", "-D"}},
	"make":      stdinMake,
	"gmake":     stdinMake,
	"crontab": {read: cronTexts, vals: []string{"-u", "-n"}, info: []string{"-l", "-r", "-e", "-c", "-V", "-T"},
		unknown: "the command installs a crontab from input the guard cannot read: cron runs its commands later"},
}

var stdinMake = stdinInterp{read: makeEvalTexts, file: []string{"-f", "--file", "--makefile"}, dash: true, permute: true,
	code: []string{"-E", "--eval"}, vals: []string{"-C", "--directory", "-I", "--include-dir", "-o", "--old-file", "--assume-old", "-W", "--what-if", "--new-file", "--assume-new"}}

// stdinRunsCode reports whether an interpreter call with the arguments
// args runs its standard input as code.
func (s stdinInterp) stdinRunsCode(args []string) bool {
	code, script := false, false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if slices.Contains(s.info, a) {
			return false
		}
		switch {
		case s.permute && (a == "--" || !strings.HasPrefix(a, "-") || a == "-"):
			continue
		case a == "-" || stdinPath(a):
			return true
		case a == "--":
			if i+1 < len(args) {
				return args[i+1] == "-" || stdinPath(args[i+1])
			}
			return !s.dash && !code
		case !strings.HasPrefix(a, "-"):
			return false // a script
		}
		for _, o := range s.file {
			v, ok := "", false
			switch {
			case a == o && i+1 < len(args):
				i++
				v, ok = args[i], true
			case strings.HasPrefix(a, o+"="):
				v, ok = strings.TrimPrefix(a, o+"="), true
			case len(o) == 2 && len(a) > 2 && strings.HasPrefix(a, o):
				v, ok = a[2:], true
			}
			if ok {
				if v == "-" || stdinPath(v) {
					return true
				}
				script = true
			}
		}
		for _, o := range s.code {
			if a == o {
				code = true
				i++
			} else if strings.HasPrefix(a, o+"=") || len(o) == 2 && strings.HasPrefix(a, o) {
				code = true
			}
		}
		for _, o := range s.vals {
			if a == o {
				i++
			}
		}
	}
	return !s.dash && !code && !script
}

// stdinPath reports whether the script path p names standard input.
func stdinPath(p string) bool {
	switch p {
	case "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0":
		return true
	}
	return false
}

// guardStdinCode checks the code piped into an interpreter of
// stdinInterps: downloaded text is denied, and a literal text is read for
// the commands it runs.
func guardStdinCode(prog string, args []shellToken, cwd string, depth int, in guardPipeIn, res *guardResult) {
	s, ok := stdinInterps[prog]
	if !ok || !in.piped || !s.stdinRunsCode(wordValues(args)) {
		return
	}
	if in.fetched {
		res.raise(guardDeny, "the command pipes downloaded or decoded text into an interpreter")
		return
	}
	if !in.hasLiteral {
		if s.unknown != "" {
			// (crontab -l; echo "…") | crontab -
			res.raise(guardAsk, s.unknown)
		}
		return
	}
	what := prog + " code on standard input"
	got, read := s.read([]string{in.literal})
	var runs []shellRun
	mark := string(rune(shellUnresolvedMark))
	for _, t := range got {
		runs = append(runs, shellRun{text: strings.ReplaceAll(t, mark, ""), unread: strings.Contains(t, mark), what: what, fresh: true})
	}
	if !read {
		runs = append(runs, shellRun{unread: true, what: what, fresh: true})
	}
	guardRuns(runs, cwd, depth, in, res)
}
