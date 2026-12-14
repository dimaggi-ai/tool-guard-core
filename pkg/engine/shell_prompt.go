package engine

import (
	"strings"
)

// Prompt and completion expansion.
//
// Some values are expanded as shell text after the command that sets them
// has run: bash expands the command substitutions in PS0, PS1, PS2 and PS4
// each time it prints the prompt (PS4 before each command under set -x),
// runs PROMPT_COMMAND before each prompt, and expands a value as a prompt
// for ${x@P}; zsh does the same for its prompt parameters under
// PROMPT_SUBST, for ${(e)x} always and for ${(%%)x} and print -P under
// PROMPT_SUBST; compgen and complete run the command of -C and expand the
// word list of -W; bind -x runs a command on a key. A reader that checks
// only the command line misses the text these run, so
// PS4='$(mkfs.ext4 /dev/sda1)' bash -x -c : was allowed.
//
// The readers here return that text as shellRuns, the model of sh -c and
// eval: a readable value is checked as commands, a value the guard cannot
// read is a run it cannot read (ask), and a value that holds fetched text
// is denied (guardRuns).

// promptVarNames are the variables whose value a shell expands as a prompt:
// bash PS0, PS1, PS2 and PS4, and the zsh prompt parameters.
var promptVarNames = map[string]bool{
	"PS0": true, "PS1": true, "PS2": true, "PS3": true, "PS4": true,
	"PROMPT": true, "PROMPT2": true, "PROMPT3": true, "PROMPT4": true,
	"RPROMPT": true, "RPROMPT2": true, "RPS1": true, "RPS2": true, "SPROMPT": true,
}

// promptRuns returns the texts that the prompt variables a command assigns
// run: the assignments before the command and before each wrapper that
// takes them (env PS4=..., sudo PS4=...), and the assignments of a
// declaration builtin (export PS4=..., declare -x PS4=...).
func promptRuns(words []shellToken) []shellRun {
	var runs []shellRun
	for n := 0; n < 64; n++ {
		for _, w := range words {
			if !isAssignmentWord(w) {
				break
			}
			runs = append(runs, promptAssignRuns(w)...)
		}
		words = stripShellGrammar(words)
		if len(words) == 0 || words[0].unresolved {
			return runs
		}
		prog := programName(zshCommandName(words[0].value))
		if flowDeclarations[prog] {
			for _, w := range words[1:] {
				if isAssignmentWord(w) {
					runs = append(runs, promptAssignRuns(w)...)
				}
			}
			return runs
		}
		spec, _, ok := wrapperSpecOf(zshCommandName(words[0].value))
		if !ok {
			if cut := commandRunnerCut(wordValues(words)); cut > 0 {
				words = words[cut:]
				continue
			}
			return runs
		}
		r, ok := readWrapper(spec, wordValues(words))
		if !ok || spec.noCmd && !r.cmd {
			return runs
		}
		if spec.assign {
			for _, w := range words[1:r.n] {
				if isAssignmentWord(w) {
					runs = append(runs, promptAssignRuns(w)...)
				}
			}
		}
		if !r.cmd {
			return runs
		}
		words = words[r.n:]
	}
	return runs
}

// promptAssignRuns returns what the assignment word w runs when it sets a
// prompt variable: the command substitutions of the value, or the whole
// value for PROMPT_COMMAND.
func promptAssignRuns(w shellToken) []shellRun {
	name, val, ok := strings.Cut(w.value, "=")
	if !ok {
		return nil
	}
	name = strings.TrimSuffix(name, "+")
	if k := strings.IndexByte(name, '['); k >= 0 {
		name = name[:k]
	}
	src := []shellToken{w}
	switch {
	case name == "PROMPT_COMMAND":
		// An array value (PROMPT_COMMAND=(a b)) holds one command per
		// element; its text is read as the list it was written as.
		val = strings.TrimSuffix(strings.TrimPrefix(val, "("), ")")
		return []shellRun{{text: val, unread: w.unresolved, what: "PROMPT_COMMAND", src: src}}
	case !promptVarNames[name]:
		return nil
	}
	return valueSubstRuns(val, w.unresolved, name, src)
}

// valueSubstRuns returns the command substitutions in a value that a shell
// expands again, as runs, and a run the guard cannot read when the value
// itself is not known.
func valueSubstRuns(val string, unread bool, what string, src []shellToken) []shellRun {
	var runs []shellRun
	for _, sub := range extractCommandSubsts(val) {
		runs = append(runs, shellRun{text: sub, what: what, src: src})
	}
	if unread {
		runs = append(runs, shellRun{unread: true, what: what, src: src})
	}
	return runs
}

// completionRuns reads compgen and complete: -C COMMAND runs a command,
// and the word list of -W is expanded, so its command substitutions run.
func completionRuns(prog string, args []shellToken) []shellRun {
	var runs []shellRun
	for j := 0; j < len(args); j++ {
		a := args[j].value
		if a == "--" || len(a) < 2 || a[0] != '-' || args[j].unresolved && !strings.HasPrefix(args[j].raw, "-") {
			break
		}
		for k := 1; k < len(a); k++ {
			if strings.IndexByte("oAGWFCXPS", a[k]) < 0 {
				continue
			}
			w := args[j]
			val := a[k+1:]
			if k+1 == len(a) {
				if j+1 >= len(args) {
					break
				}
				j++
				w = args[j]
				val = w.value
			}
			switch a[k] {
			case 'C':
				runs = append(runs, shellRun{text: val, unread: w.unresolved, what: prog + " -C", fresh: true, src: []shellToken{w}})
			case 'W':
				runs = append(runs, valueSubstRuns(val, w.unresolved, prog+" -W", []shellToken{w})...)
			}
			break
		}
	}
	return runs
}

// mapfileRuns reads bash mapfile and readarray: -C CALLBACK runs CALLBACK
// as a command, with the index and the line read on standard input as its
// last two words, every -c QUANTUM lines.
func mapfileRuns(prog string, args []shellToken) []shellRun {
	var runs []shellRun
	for j := 0; j < len(args); j++ {
		a := args[j].value
		if a == "--" || len(a) < 2 || a[0] != '-' || args[j].unresolved && !strings.HasPrefix(args[j].raw, "-") {
			break
		}
		for k := 1; k < len(a); k++ {
			if strings.IndexByte("dnOsuCc", a[k]) < 0 {
				continue
			}
			w := args[j]
			val := a[k+1:]
			if k+1 == len(a) {
				if j+1 >= len(args) {
					break
				}
				j++
				w = args[j]
				val = w.value
			}
			if a[k] == 'C' {
				text := ""
				if strings.TrimSpace(val) != "" {
					text = val + ` 0 "$` + guardStdinItems + `"`
				}
				runs = append(runs, shellRun{text: text, unread: w.unresolved, what: prog + " -C", src: []shellToken{w}})
			}
			break
		}
	}
	return runs
}

// fcRuns reads fc, which runs commands from the shell history again: with
// -s or -e -, as they are; otherwise after an editor (-e EDITOR, $FCEDIT)
// changes them. The guard cannot read the history, so that is a text it
// cannot read; the editor of -e runs as a command. fc -l lists the history
// and runs nothing.
func fcRuns(args []shellToken) []shellRun {
	var runs []shellRun
	for j := 0; j < len(args); j++ {
		a := args[j].value
		if a == "--" || len(a) < 2 || a[0] != '-' || args[j].unresolved && !strings.HasPrefix(args[j].raw, "-") {
			break
		}
		if isAllDigits(a[1:]) {
			break // fc -3: a history entry counted back
		}
		for k := 1; k < len(a); k++ {
			switch a[k] {
			case 'l':
				return nil
			case 'e':
				w := args[j]
				val := a[k+1:]
				if k+1 == len(a) && j+1 < len(args) {
					j++
					w = args[j]
					val = w.value
				}
				if val != "-" {
					runs = append(runs, shellRun{text: val, unread: w.unresolved, what: "fc -e", src: []shellToken{w}})
				}
				k = len(a)
			}
		}
	}
	return append(runs, shellRun{unread: true, what: "fc"})
}

// bindRuns reads bash bind -x KEYSEQ:COMMAND, which runs COMMAND when the
// key is typed.
func bindRuns(args []shellToken) []shellRun {
	var runs []shellRun
	for j := 0; j < len(args); j++ {
		a := args[j].value
		if a == "--" || len(a) < 2 || a[0] != '-' {
			break
		}
		for k := 1; k < len(a); k++ {
			if strings.IndexByte("mfqurx", a[k]) < 0 {
				continue
			}
			w := args[j]
			val := a[k+1:]
			if k+1 == len(a) {
				if j+1 >= len(args) {
					break
				}
				j++
				w = args[j]
				val = w.value
			}
			if a[k] == 'x' {
				for _, text := range bindCommands(val) {
					runs = append(runs, shellRun{text: text, unread: w.unresolved, what: "bind -x", src: []shellToken{w}})
				}
				if w.unresolved && len(runs) == 0 {
					runs = append(runs, shellRun{unread: true, what: "bind -x", src: []shellToken{w}})
				}
			}
			break
		}
	}
	return runs
}

// bindCommands returns the command of a bind -x value "KEYSEQ": COMMAND,
// as written and, when it is in double quotes, without them.
func bindCommands(v string) []string {
	v = strings.TrimLeft(v, " \t")
	rest := v
	if strings.HasPrefix(v, `"`) {
		j := 1
		for j < len(v) && v[j] != '"' {
			if v[j] == '\\' {
				j++
			}
			j++
		}
		if j < len(v) {
			rest = v[j+1:]
		}
	}
	k := strings.IndexByte(rest, ':')
	if k < 0 {
		return nil
	}
	cmd := strings.TrimLeft(rest[k+1:], " \t")
	out := []string{cmd}
	if len(cmd) >= 2 && cmd[0] == '"' && cmd[len(cmd)-1] == '"' {
		out = append(out, strings.ReplaceAll(cmd[1:len(cmd)-1], `\"`, `"`))
	}
	return out
}

// printPromptRuns reads zsh print -P, which expands each argument as a
// prompt: under PROMPT_SUBST its command substitutions run. print -s and
// -S put the arguments in the history as one command line, and -z on the
// editing buffer stack, where r, fc -e - and fc -s run them again: the
// line is read as a command, as history -s ARGS is. Without -r print reads
// backslash escapes in the arguments first, so a line with a backslash is
// one the guard cannot read.
func printPromptRuns(args []shellToken) []shellRun {
	prompt, hist, raw := false, false, false
	j := 0
	for ; j < len(args); j++ {
		a := args[j].value
		if a == "-" || a == "--" {
			j++
			break
		}
		if len(a) < 2 || a[0] != '-' {
			break
		}
		skip := false
		for k := 1; k < len(a); k++ {
			switch a[k] {
			case 'P':
				prompt = true
			case 's', 'S', 'z':
				hist = true
			case 'r':
				raw = true
			}
			if strings.IndexByte("uCvxXf", a[k]) >= 0 {
				skip = k+1 == len(a)
				break
			}
		}
		if skip {
			j++
		}
	}
	var runs []shellRun
	if hist && j < len(args) {
		run := shellRun{what: "print -s", src: args[j:]}
		parts := make([]string, 0, len(args)-j)
		for _, w := range args[j:] {
			run.unread = run.unread || w.unresolved || !raw && strings.Contains(w.value, `\`)
			parts = append(parts, w.value)
		}
		run.text = strings.Join(parts, " ")
		runs = append(runs, run)
	}
	if !prompt {
		return runs
	}
	for _, w := range args[j:] {
		runs = append(runs, valueSubstRuns(w.value, w.unresolved, "print -P", []shellToken{w})...)
	}
	return runs
}

// promptSink is an expansion in a text that expands the value of a
// variable as shell text: bash ${x@P}, zsh ${(e)x} and ${(%%)x}. name is
// "" when the guard cannot read which variable it is (${!x@P}).
type promptSink struct {
	name, what string
}

// textPromptSinks returns the prompt sinks in text. Quotes are not read: a
// sink in single quotes is literal in a command but expands in a
// here-document, and reading it in both is the safe side.
func textPromptSinks(text string) []promptSink {
	var out []promptSink
	for i := 0; i+1 < len(text); i++ {
		if text[i] != '$' || text[i+1] != '{' {
			continue
		}
		end := skipParamExpansion(text, i+1)
		if end > len(text) || end < i+3 || text[end-1] != '}' {
			continue
		}
		inner := text[i+2 : end-1]
		flags := ""
		if strings.HasPrefix(inner, "(") {
			k := strings.IndexByte(inner, ')')
			if k < 0 {
				continue
			}
			flags, inner = inner[1:k], inner[k+1:]
		}
		indirect := strings.HasPrefix(inner, "!")
		inner = strings.TrimPrefix(inner, "!")
		n := 0
		for n < len(inner) && isNameChar(inner[n]) {
			n++
		}
		name, op := inner[:n], inner[n:]
		if strings.HasPrefix(op, "[") {
			if k := strings.IndexByte(op, ']'); k >= 0 {
				op = op[k+1:]
			}
		}
		if indirect || n == 0 || !isNameStart(name[0]) {
			name = ""
		}
		switch {
		case strings.HasPrefix(op, "@P"):
			out = append(out, promptSink{name: name, what: "${" + name + "@P}"})
		case strings.ContainsRune(flags, 'e'):
			out = append(out, promptSink{name: name, what: "${(e)" + name + "}"})
		case strings.Contains(flags, "%%"):
			out = append(out, promptSink{name: name, what: "${(%%)" + name + "}"})
		}
	}
	return out
}

// guardPromptSinks checks the prompt sinks of a command text (toks are its
// tokens): each value the text assigns to the variable is checked as the
// commands its substitutions run. A variable that holds fetched text is
// denied, and one whose value the guard cannot read is asked about.
func guardPromptSinks(text string, toks []shellToken, cwd string, depth int, vars map[string]bool, res *guardResult) {
	for _, s := range textPromptSinks(text) {
		if s.name == "" {
			res.raise(guardAsk, s.what+" expands as shell text a variable the guard cannot read")
			continue
		}
		if vars[s.name] {
			res.raise(guardDeny, s.what+" runs text that a download or a decoder produces")
			continue
		}
		vals, _, ok := textVarValues(toks, s.name)
		if !ok || len(vals) == 0 {
			res.raise(guardAsk, s.what+" expands as shell text a value the guard cannot read")
			continue
		}
		for _, v := range vals {
			for _, sub := range extractCommandSubsts(v) {
				r := guardCommand(sub, cwd, depth+1)
				res.raise(r.verdict, r.reason)
			}
		}
	}
}

// textVarValues returns the literal values the words of toks assign to the
// variable name (name=VALUE, a declaration's name=VALUE, the words of
// env and sudo), and unset when a bare name after unset, local or declare
// may leave it unset. ok is false when the text sets it in a way the guard
// cannot read: an assignment of an expansion, name+=, read name, for name,
// "name=x" given to eval, or ${name:=x}.
func textVarValues(toks []shellToken, name string) (vals []string, unset bool, ok bool) {
	prefix := name + "="
	prog := ""
	atStart := true
	for _, t := range toks {
		if t.kind == tokSep {
			atStart, prog = true, ""
			continue
		}
		if t.kind != tokWord {
			continue
		}
		if atStart && !shellAssignRe.MatchString(t.raw) {
			atStart = false
			prog = t.value
		}
		if !strings.Contains(t.raw, name) {
			continue
		}
		switch {
		case strings.HasPrefix(t.raw, prefix):
			v, readable := t.value[len(prefix):], !t.unresolved
			if !readable {
				v, readable = ansiCWordValue(t.raw[len(prefix):])
			}
			if !readable {
				return nil, false, false
			}
			vals = append(vals, v)
			continue
		case t.raw == name && ifsDeclProgs[prog] && prog != t.value:
			unset = true
			continue
		}
		if !nameOnlyExpanded(t.raw, name) {
			return nil, false, false
		}
	}
	return vals, unset, true
}
