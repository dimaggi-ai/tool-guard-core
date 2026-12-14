package engine

import "strings"

// launchedTextsTouchProtected checks the commands that one command of a
// segment starts, each like a command of its own: what the readers the net
// shares find (wrapperRuns, commandRuns: su -c TEXT, script -c, watch,
// cmd /c, wsl, git aliases, the commands of perl -e and node -e, parallel,
// split --filter) and the commands of find -exec. A launcher that reads its
// commands from standard input (sudo -s, wsl with no command) is read as a
// shell that does. A shell started with -c (isShellInterpreter) is read by
// the caller. Before, these texts were read only for a write through a name
// the check cannot read (netShellTexts), so a rule that needs the program,
// such as the names split writes or tar -x -C DIR, did not see them.
func launchedTextsTouchProtected(toks, seg []shellToken, prefixes []string, depth int, bases []string) (bool, string) {
	cw := commandWords(seg)
	runs, _ := wrapperRuns(cw)
	words := stripCommandPrefix(cw)
	if len(words) > 0 && !words[0].unresolved {
		prog := programName(words[0].value)
		if !isShellInterpreter(prog) {
			runs = append(runs, commandRuns(words)...)
		}
		if prog == "find" || prog == "bfs" {
			runs = append(runs, findExecRuns(words[1:])...)
		}
	}
	stdin, cmdIn := false, false
	for _, r := range runs {
		if cmdStdinRun(r) {
			cmdIn = true
			continue
		}
		if r.stdin {
			stdin = true
			continue
		}
		// A text whose reader kept no marks (program code that is not
		// parsed, docs/protect.md) adds nothing.
		text, ok := r.markedText()
		if !ok || strings.TrimSpace(text) == "" {
			continue
		}
		if depth >= maxShellSubstDepth {
			return true, shortRaw(text)
		}
		// A shell the text starts with no text of its own reads the
		// standard input of this command (git -c alias.x='!bash' x), and
		// so does cmd (cmd //c cmd), which reads it as cmd lines.
		sh, cmd := textReadsStdin(text, depth+1)
		stdin = stdin || sh
		cmdIn = cmdIn || cmd
		// eval runs its text in this shell, where the check of the
		// variables the command line sets (the link and write checks)
		// already reads a program it cannot name; an unread program
		// there is left to those checks, as it was.
		if r.what == "eval" {
			if hit, target := shellTouchesProtectedRec(text, prefixes, depth+1, bases, nil); hit {
				return true, strings.ReplaceAll(target, string(rune(shellUnresolvedMark)), "$…")
			}
			continue
		}
		arg := shellToken{kind: tokWord, value: strings.ReplaceAll(text, string(rune(shellUnresolvedMark)), ""), raw: text, marked: text}
		if hit, target := shellCommandArgTouchesProtected(arg, prefixes, depth+1, bases); hit {
			return true, target
		}
	}
	if cmdIn {
		if hit, target := cmdStdinTouchesProtected(toks, prefixes, depth, bases); hit {
			return true, target
		}
	}
	if stdin {
		return stdinShellTouchesProtected(toks, prefixes, depth, bases)
	}
	return false, ""
}

// textReadsStdin reports whether a command of the text reads commands from
// standard input, as a shell (sh) or as cmd.exe (cmd): a shell with no text
// (shellReadsStdin) or a launcher that does (wrapperRuns, commandRuns, and
// cmdStdinRun for cmd), also in a text the text starts. A command that is
// not the first of a pipeline reads its input from the command before it;
// it is counted too, which can only add a check. Past the depth the check
// reads, both are reported.
func textReadsStdin(text string, depth int) (sh, cmd bool) {
	if depth >= maxShellSubstDepth {
		return true, true
	}
	for _, seg := range splitShellSegments(tokenizeShellZsh(text)) {
		cw := commandWords(seg)
		runs, _ := wrapperRuns(cw)
		words := stripCommandPrefix(cw)
		if len(words) > 0 && !words[0].unresolved {
			if isShellInterpreter(words[0].value) {
				s, c := shellStdinReaders(words[0].value, words[1:], depth)
				sh, cmd = sh || s, cmd || c
			} else {
				runs = append(runs, commandRuns(words)...)
			}
		}
		for _, r := range runs {
			switch {
			case cmdStdinRun(r):
				cmd = true
			case r.stdin:
				sh = true
			default:
				if t, ok := r.markedText(); ok {
					s, c := textReadsStdin(t, depth+1)
					sh, cmd = sh || s, cmd || c
				}
			}
		}
		if sh && cmd {
			return
		}
	}
	return
}

// cmdStdinTouchesProtected is the check for a command that holds cmd.exe
// reading its standard input as cmd lines: each text cmdStdinTexts gives is
// checked as a command. Past the depth the check reads, the call is not
// known.
func cmdStdinTouchesProtected(toks []shellToken, prefixes []string, depth int, bases []string) (bool, string) {
	if depth >= maxShellSubstDepth {
		return true, shortRaw(shellTokensText(toks))
	}
	for _, text := range cmdStdinTexts(toks) {
		if hit, target := shellTouchesProtectedRec(text, prefixes, depth+1, bases, nil); hit {
			return true, strings.ReplaceAll(target, string(rune(shellUnresolvedMark)), "$…")
		}
	}
	return false, ""
}

// shellTokensText returns the words and operators of toks joined with
// blanks, as written.
func shellTokensText(toks []shellToken) string {
	parts := make([]string, 0, len(toks))
	for _, t := range toks {
		if t.kind == tokWord {
			parts = append(parts, t.raw)
		} else {
			parts = append(parts, t.fd+t.value)
		}
	}
	return strings.Join(parts, " ")
}

// findExecRuns returns the commands find runs with -exec, -execdir, -ok and
// -okdir, each as a text of its words. args are the words after find.
func findExecRuns(args []shellToken) []shellRun {
	var runs []shellRun
	for i := 0; i < len(args); i++ {
		switch args[i].value {
		case "-exec", "-execdir", "-ok", "-okdir":
		default:
			continue
		}
		end := i + 1
		for end < len(args) && args[end].value != ";" && args[end].value != "+" {
			end++
		}
		// With no ; or + after it find stops with an error and runs
		// nothing (find . -exec rm x /, the Windows reading of
		// `-exec rm x \;`), unless a word the check cannot read is the end.
		parts := make([]string, 0, end-i-1)
		for _, w := range args[i+1 : end] {
			parts = append(parts, launchedWord(wordMarked(w)))
		}
		if len(parts) > 0 && (end < len(args) || anyUnresolved(args[i+1:end])) {
			runs = append(runs, shellRun{what: "find " + args[i].value, marked: strings.Join(parts, " "), src: args[i+1 : end]})
		}
		i = end
	}
	return runs
}

// anyUnresolved reports whether one of the words holds an expansion the
// check cannot read.
func anyUnresolved(words []shellToken) bool {
	for _, w := range words {
		if w.unresolved {
			return true
		}
	}
	return false
}

// launchedWord writes a word for the tokenizer: as it is when it holds no
// character the shell reads, else single-quoted. In a word left as it is,
// a leading ~ is read as the home directory, as the outer word was; in a
// quoted word (one with a blank) it is not, but the outer command's own
// check has read that word already.
func launchedWord(v string) string {
	if v != "" && launchedPlainWord.MatchString(v) {
		return v
	}
	return shellQuoteWord(v)
}

var launchedPlainWord = lazyRegexp("^[A-Za-z0-9._/+@%:,=~{}\x00-]+$")
