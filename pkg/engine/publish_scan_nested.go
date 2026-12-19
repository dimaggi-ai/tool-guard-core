package engine

import (
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// This file holds the parts of ReadPublishCommand that read a command run
// through another one: a shell's -c text, eval, trap, script -c, su -c,
// watch, parallel, find -exec, an alias, inline program code; the
// variables a command assigns; and the output of a command substitution in
// a text a step publishes.

// pubReader holds what ReadPublishCommand learns across the texts it reads.
type pubReader struct {
	// full is the whole command text. A text the reader cannot read is
	// reported only when full holds a publish verb (pubVerbText).
	full string
	// aliases are the shell aliases the command defines; an alias whose
	// value is not literal maps to pubAliasUnknown.
	aliases map[string]string
	// gitAliases are the git aliases the command defines with
	// git config alias.NAME VALUE.
	gitAliases map[string]string
	// reads counts the texts read (pubMaxReads).
	reads int
}

// pubAliasUnknown stands for an alias value the reader cannot read.
const pubAliasUnknown = "\x00"

// pubSegCtx is the segment a simple command stands in, for its standard
// input.
type pubSegCtx struct {
	segs []pubSeg
	docs [][]hereDoc
	si   int
}

// pubWrap is what the wrappers before a command (env, sudo, xargs, chroot)
// change.
type pubWrap struct {
	viaXargs, chdir, gitEnv bool
}

var (
	pubGitWordRe  = lazyRegexp(`\bgit\b`)
	pubVerbWordRe = lazyRegexp(`\b(push|commit|add|stage|send-pack|subtree|send-email)\b`)
	// gh with a command that can publish, as two words of a command line
	// (gh pr ...) or as two list elements of program code ('gh', 'pr').
	// The word gh alone also stands in a search pattern or a sentence.
	pubGhWordRe   = lazyRegexp("(^|[\\s'\"(;&|`])gh['\"]?[\\s,]+['\"]?(pr|issue|release|gist|repo|api|label|variable|workflow|discussion|project)\\b")
	pubCodeVerbRe = lazyRegexp(`\b(push|commit|add)\b`)
	pubCodeGhRe   = pubGhWordRe
	pubInterpRe   = lazyRegexp(`^(python[0-9.]*|pypy[0-9.]*|node|nodejs|bun|deno|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|lua[0-9.]*|luajit|Rscript|osascript|tclsh|groovy)$`)
)

// pubVerbText reports whether text holds a publish verb: the word git
// with push, commit, add, stage, send-pack or subtree, or the word gh.
func pubVerbText(text string) bool {
	return PublishVerbText(text)
}

// PublishVerbText reports whether text holds a publish verb: the word git
// with push, commit, add, stage, send-pack or subtree, or the word gh.
func PublishVerbText(text string) bool {
	return pubGitWordRe.MatchString(text) && pubVerbWordRe.MatchString(text) || pubGhWordRe.MatchString(text)
}

// hidden returns a step of kind "unread" with note when the whole command
// holds a publish verb, and nothing otherwise.
func (r *pubReader) hidden(note string) []PublishStep {
	if !pubVerbText(r.full) {
		return nil
	}
	return pubUnread(note)
}

func pubUnread(note string) []PublishStep {
	return []PublishStep{{Kind: "unread", Unread: []string{note}}}
}

// pubPeel removes the wrappers before a command (env, sudo, nohup, xargs,
// chroot) and returns the command, the wrapper words, and what the
// wrappers change.
func pubPeel(words []shellToken) (inner, peeled []shellToken, f pubWrap) {
	in, _ := unwrapShellWrappers(wordValues(words))
	peeled = words[:len(words)-len(in)]
	words = words[len(words)-len(in):]
	if len(words) > 0 && strings.HasPrefix(words[0].raw, "=") {
		// zsh =cmd runs cmd.
		if name := zshCommandName(words[0].value); name != words[0].value {
			w := words[0]
			w.value, w.marked = name, name
			words = append([]shellToken{w}, words[1:]...)
		}
	}
	viaEnv := false
	for _, w := range peeled {
		b := filepath.Base(zshCommandName(w.value))
		f.viaXargs = f.viaXargs || b == "xargs" || b == "parallel"
		viaEnv = viaEnv || filepath.Base(w.value) == "env"
		f.gitEnv = f.gitEnv || strings.Contains(w.value, "=") && publishGitEnvChangesRepo(w.value)
		// env -C DIR, env --chdir=DIR, sudo -D DIR, sudo --chdir DIR
		// and chroot run the command in another directory. -C is a
		// directory only for env: sudo -C takes a file descriptor
		// number and doas -C a configuration file.
		switch v := w.value; {
		case v == "-C" && viaEnv, v == "-D" || v == "-R" || v == "--chdir" || v == "--chroot",
			strings.HasPrefix(v, "--chdir="), strings.HasPrefix(v, "--chroot="),
			filepath.Base(v) == "chroot":
			f.chdir = true
		}
	}
	return words, peeled, f
}

// simple reads one simple command: its wrappers, then the command.
func (r *pubReader) simple(words []shellToken, sc pubSegCtx, vars *pubVars, depth int, gitEnv bool) []PublishStep {
	inner, _, f := pubPeel(words)
	var steps []PublishStep
	// What a prompt variable the command assigns runs (shell_prompt.go).
	if pr := promptRuns(words); len(pr) > 0 {
		steps = r.runs("a prompt variable", pr, sc, vars, depth)
	}
	if wr, _ := wrapperRuns(words); len(wr) > 0 && (len(inner) == 0 || filepath.Base(inner[0].value) != "parallel") {
		// The text a wrapper before the command runs (sudo -s reading
		// standard input, env -S TEXT). r.parallel reads what parallel
		// runs.
		steps = append(steps, r.runs(filepath.Base(zshCommandName(words[0].value)), wr, sc, vars, depth)...)
	}
	if len(inner) == 0 {
		return steps
	}
	steps = append(steps, r.command(inner, sc, vars, depth)...)
	for i := range steps {
		st := &steps[i]
		if strings.HasPrefix(st.Kind, "git") && (gitEnv || f.gitEnv) {
			st.DirUnknown = true
		}
		st.DirUnknown = st.DirUnknown || f.chdir
		if st.stdin {
			in, ok := publishStdin(sc.segs, sc.docs, sc.si, 0)
			if !ok {
				st.Unread = append(st.Unread, "content from standard input")
			} else {
				for _, f := range in.files {
					addPubFile(st, f)
				}
				st.Texts = append(st.Texts, in.texts...)
				st.Diffs = append(st.Diffs, in.diffs...)
				st.Logs = append(st.Logs, in.logs...)
				if st.Kind == "gh" {
					// GitHub would show the output, as with a gh text
					// (pubSubstContent).
					st.Unread = append(st.Unread, in.substUnread...)
				}
			}
			st.stdin = false
		}
		if f.viaXargs {
			pubXargs(st)
		}
	}
	return steps
}

// pubXargs marks a step whose operands xargs adds.
func pubXargs(st *PublishStep) {
	if st.Kind == "git-add" {
		st.PathsUnknown = true
		return
	}
	st.Unread = append(st.Unread, "operands from xargs")
}

// command reads a command after its wrappers.
func (r *pubReader) command(words []shellToken, sc pubSegCtx, vars *pubVars, depth int) []PublishStep {
	w0 := words[0]
	if w0.unresolved {
		if r.unresolvedHides(words) {
			return pubUnread("a command whose name is built from a variable or a substitution")
		}
		return nil
	}
	if a, ok := r.aliases[w0.value]; ok && w0.raw == w0.value {
		if a == pubAliasUnknown {
			return r.hidden("an alias whose value the scan cannot read")
		}
		return r.read(a+" "+pubRawJoin(words[1:]), depth+1, vars)
	}
	prog := filepath.Base(w0.value)
	switch {
	case prog == "git":
		// The texts git runs (rebase -x, -c core.pager, bisect run:
		// readGitCall). Its aliases are read by readGitPublish.
		steps := r.runs("git", readGitCall(nil, words[1:]).shellRuns(false), sc, vars, depth)
		step, ok, text := readGitPublish(words, r.gitAliases)
		if text != "" {
			return append(steps, r.read(text, depth+1, vars)...)
		}
		r.noteGitConfig(words)
		if ok {
			return append(steps, step)
		}
		return steps
	case prog == "gh":
		var steps []PublishStep
		if step, ok := readGhPublish(words); ok {
			steps = append(steps, step)
		}
		if step, ok := readGhRepoPush(words); ok {
			steps = append(steps, step)
		}
		if step, ok := readGhWords(words); ok && !pubTextsFind(steps) {
			steps = append(steps, step)
		}
		return steps
	case prog == "alias" && w0.raw == "alias":
		for _, w := range words[1:] {
			name, val, ok := strings.Cut(w.value, "=")
			if !ok || name == "" || strings.HasPrefix(name, "-") {
				continue
			}
			if w.unresolved {
				val = pubAliasUnknown
			}
			r.aliases[name] = val
		}
	case prog == "busybox" || prog == "toybox":
		if len(words) > 1 {
			return r.simple(words[1:], sc, vars, depth, false)
		}
	case prog == "parallel":
		// Before the wrappers that take no command: the scan reads the
		// command and its ::: arguments itself.
		return r.parallel(words[1:], sc, vars, depth)
	case isShellInterpreter(prog), prog == "eval", prog == "trap", prog == "watch", isNoCmdWrapper(w0.value),
		prog == "compgen", prog == "complete", prog == "bind", prog == "print":
		return r.runs(prog, commandRuns(words), sc, vars, depth)
	case prog == "find":
		return r.find(words[1:], sc, vars, depth)
	case pubInterpRe.MatchString(prog):
		return pubInlineCode(words[1:])
	}
	return nil
}

// runs reads the command texts a command runs (commandRuns and
// wrapperRuns, the lists the env egress check follows too): the text of sh
// -c, eval, trap, watch, su -c, script -c and the other wrappers of
// wrapperSpecs, and the commands a shell reads from
// standard input when that is a here-string, a here-document or the output
// of echo, printf or cat. A text built from an expansion is not read; a
// script file is out of the scan's reach whether its name is a literal or
// a variable, and so are the arguments it is given (`bash run.sh "$@"`).
func (r *pubReader) runs(prog string, runs []shellRun, sc pubSegCtx, vars *pubVars, depth int) []PublishStep {
	var out []PublishStep
	for _, run := range runs {
		switch {
		case run.stdin && run.maybe:
		case run.stdin:
			in, ok := publishStdin(sc.segs, sc.docs, sc.si, 0)
			if !ok {
				out = append(out, r.hidden("commands "+prog+" reads from standard input")...)
				continue
			}
			seen := map[string]bool{}
			for _, t := range in.texts {
				// The readings of printf output are mostly the same text.
				k := strings.ReplaceAll(t.Text, `\n`, "\n")
				if seen[k] || strings.TrimSpace(k) == "" {
					continue
				}
				seen[k] = true
				out = append(out, r.read(k, depth+1, newPubVars())...)
			}
		case run.unread:
			out = append(out, r.hidden("a command that "+run.what+" runs from text the scan cannot read")...)
		default:
			v := vars
			if run.fresh {
				v = newPubVars()
			}
			out = append(out, r.read(run.text, depth+1, v)...)
		}
	}
	return out
}

// pubParallelValueOpts are the options of GNU parallel that take the next
// word as their value.
var pubParallelValueOpts = []string{"-j", "-S", "-N", "-n", "-P", "-E", "-I", "-a", "-d", "-C", "-L", "-l",
	"--jobs", "--sshlogin", "--arg-file", "--delimiter", "--colsep", "--tagstring", "--results",
	"--joblog", "--workdir", "--wd", "--timeout", "--retries", "--halt", "--max-args", "--max-replace-args"}

// parallel reads parallel [OPTIONS] COMMAND... [::: ARGS]: the command
// runs once for each argument, appended or put in place of {}. Without
// ::: the arguments come from standard input, as with xargs.
func (r *pubReader) parallel(args []shellToken, sc pubSegCtx, vars *pubVars, depth int) []PublishStep {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i].value, "-") && !strings.HasPrefix(args[i].value, ":::") {
		if slices.Contains(pubParallelValueOpts, args[i].value) {
			i++
		}
		i++
	}
	if i >= len(args) {
		return nil
	}
	var cmd, operands []shellToken
	sep := false
	for _, w := range args[i:] {
		switch {
		case w.value == ":::" || w.value == "::::" || w.value == ":::+" || w.value == "::::+":
			sep = true
		case sep:
			operands = append(operands, w)
		default:
			cmd = append(cmd, w)
		}
	}
	if len(cmd) == 0 {
		return nil
	}
	placeholder := false
	for k, w := range cmd {
		if strings.Contains(w.value, "{") && strings.Contains(w.value, "}") {
			cmd[k] = shellToken{kind: tokWord, raw: w.raw, unresolved: true}
			placeholder = true
		}
	}
	if sep && !placeholder {
		cmd = append(slices.Clone(cmd), operands...)
	}
	steps := r.simple(cmd, sc, vars, depth, false)
	if !sep {
		for k := range steps {
			pubXargs(&steps[k])
		}
	}
	return steps
}

// find reads the commands of find -exec, -execdir, -ok and -okdir. {} is
// a path find gives, read as a word built from a variable; a command of
// -execdir runs in the directory of each file.
func (r *pubReader) find(args []shellToken, sc pubSegCtx, vars *pubVars, depth int) []PublishStep {
	var out []PublishStep
	for i := 0; i < len(args); i++ {
		v := args[i].value
		if v != "-exec" && v != "-execdir" && v != "-ok" && v != "-okdir" {
			continue
		}
		var cmd []shellToken
		j := i + 1
		for ; j < len(args); j++ {
			w := args[j]
			if w.value == ";" || (w.value == "+" && len(cmd) > 0 && strings.Contains(cmd[len(cmd)-1].raw, "{}")) {
				break
			}
			if strings.Contains(w.value, "{}") {
				w = shellToken{kind: tokWord, raw: w.raw, unresolved: true}
			}
			cmd = append(cmd, w)
		}
		i = j
		if len(cmd) == 0 {
			continue
		}
		steps := r.simple(cmd, sc, vars, depth, false)
		for k := range steps {
			if strings.HasSuffix(v, "dir") {
				steps[k].DirUnknown = true
			}
		}
		out = append(out, steps...)
	}
	return out
}

// pubInlineCode reads python -c, node -e, perl -e, ruby -e, php -r and
// the like: inline code that names git with push, commit or add, or gh,
// may publish what the scan does not see. A script file is not read.
func pubInlineCode(args []shellToken) []PublishStep {
	for i, w := range args {
		v := w.value
		code := ""
		switch {
		case v == "eval" && i == 0, v == "--eval" || v == "--print" || v == "-c" || v == "-e" || v == "-E" || v == "-p" || v == "-r":
			if i+1 < len(args) {
				code = pubWordText(args[i+1])
			}
		case strings.HasPrefix(v, "--eval=") || strings.HasPrefix(v, "--print="):
			_, code, _ = strings.Cut(w.raw, "=")
		case len(v) > 2 && v[0] == '-' && v[1] != '-' && strings.ContainsAny(v[len(v)-1:], "ceE"):
			if i+1 < len(args) {
				code = pubWordText(args[i+1])
			}
		}
		if code == "" {
			continue
		}
		if pubGitWordRe.MatchString(code) && pubCodeVerbRe.MatchString(code) || pubCodeGhRe.MatchString(code) {
			return pubUnread("a git or gh command that inline program code runs")
		}
	}
	return nil
}

// unresolvedHides reports whether a command whose name is not known may be
// a publish command: a word of it is git, gh, push, commit or add, its
// name names one, or a variable it uses was assigned text that does.
func (r *pubReader) unresolvedHides(words []shellToken) bool {
	for _, w := range words {
		if !w.unresolved && w.raw == w.value {
			switch w.value {
			case "git", "gh", "push", "commit", "add":
				return true
			}
		}
	}
	if pubVerbText(words[0].raw) {
		return true
	}
	for _, m := range pubVarRefRe.FindAllStringSubmatch(words[0].raw, -1) {
		if r.assignedPublishText(m[1]) {
			return true
		}
	}
	return false
}

var pubVarRefRe = lazyRegexp(`\$\{?([A-Za-z_][A-Za-z0-9_]*)`)

// assignedPublishText reports whether the command assigns name a text
// that holds a publish verb: NAME=... up to the end of its command.
func (r *pubReader) assignedPublishText(name string) bool {
	re := regexp.MustCompile(`(^|[\s;&|(])` + regexp.QuoteMeta(name) + `=`)
	for _, loc := range re.FindAllStringIndex(r.full, -1) {
		rest := r.full[loc[1]:]
		if k := strings.IndexAny(rest, "\n;&|"); k >= 0 {
			rest = rest[:k]
		}
		if pubVerbText(rest) {
			return true
		}
	}
	return false
}

// noteGitConfig records git config alias.NAME VALUE.
func (r *pubReader) noteGitConfig(words []shellToken) {
	i := 1
	for i < len(words) && strings.HasPrefix(words[i].value, "-") {
		if slices.Contains(pubGitValueOpts, words[i].value) {
			i++
		}
		i++
	}
	if i >= len(words) || words[i].value != "config" {
		return
	}
	var operands []shellToken
	args := words[i+1:]
	for k := 0; k < len(args); k++ {
		v := args[k].value
		switch {
		case v == "-f" || v == "--file" || v == "--blob" || v == "--type":
			k++
		case strings.HasPrefix(v, "-"):
		case len(operands) == 0 && (v == "set" || v == "add") && k == 0:
		default:
			operands = append(operands, args[k])
		}
	}
	if len(operands) < 2 {
		return
	}
	key := operands[0].value
	if len(key) <= 6 || !strings.EqualFold(key[:6], "alias.") {
		return
	}
	if operands[1].unresolved {
		r.gitAliases[key[6:]] = pubAliasUnknown
		return
	}
	r.gitAliases[key[6:]] = operands[1].value
}

// pubRawJoin joins the words as written.
func pubRawJoin(words []shellToken) string {
	parts := make([]string, len(words))
	for i, w := range words {
		parts[i] = w.raw
	}
	return strings.Join(parts, " ")
}

// pubCreators are programs that may create a file a later command of the
// same command line names.
var pubCreators = map[string]bool{
	"cp": true, "mv": true, "tee": true, "install": true, "ln": true, "dd": true, "curl": true,
	"wget": true, "git": true, "gh": true, "rsync": true, "scp": true, "tar": true, "unzip": true,
	"base64": true, "python": true, "python3": true, "node": true, "perl": true, "ruby": true,
	"sh": true, "bash": true, "zsh": true, "jq": true, "sed": true, "awk": true,
}

// pubCreatesBefore returns, for each segment, whether a segment before it
// may create a file: a write redirection or a program of pubCreators.
func pubCreatesBefore(segs []pubSeg) []bool {
	out := make([]bool, len(segs))
	seen := false
	for i, seg := range segs {
		out[i] = seen
		for k, t := range seg.toks {
			if t.kind == tokRedirWrite && !(k+1 < len(seg.toks) && seg.toks[k+1].value == "/dev/null" && !seg.toks[k+1].unresolved) {
				seen = true
			}
		}
		words := commandWords(seg.toks)
		for len(words) > 0 && isPublishAssignment(words[0]) {
			words = words[1:]
		}
		if inner, _, _ := pubPeel(words); len(inner) > 0 && !inner[0].unresolved && pubCreators[filepath.Base(inner[0].value)] {
			seen = true
		}
	}
	return out
}

// readGhWords reads a gh command whose words hold a key in a provider
// format: GitHub may store or show any argument (a label, a search, an
// alias, a variable). gh secret set, which stores a secret, and gh auth
// are not read.
func readGhWords(words []shellToken) (PublishStep, bool) {
	if len(words) > 1 && !words[1].unresolved {
		switch words[1].value {
		case "auth":
			return PublishStep{}, false
		case "secret":
			if sub, verb, _, ok := ghArgs(words); ok && sub == "secret" && verb == "set" {
				return PublishStep{}, false
			}
		}
	}
	parts := make([]string, 0, len(words))
	for _, w := range words[1:] {
		parts = append(parts, pubWordText(w))
	}
	text := strings.Join(parts, " ")
	if f, _ := ScanPublishFile("(command) gh arguments", text); len(f) == 0 {
		return PublishStep{}, false
	}
	return PublishStep{Kind: "gh", Texts: []PublishText{{Name: "gh arguments", Text: text}}}, true
}

// pubTextsFind reports whether a text of the steps holds a key: the words
// of the command are then scanned already.
func pubTextsFind(steps []PublishStep) bool {
	for _, st := range steps {
		for _, t := range st.Texts {
			if f, _ := ScanPublishFile("(command) "+t.Name, t.Text); len(f) > 0 {
				return true
			}
		}
	}
	return false
}

// hasUnquotedGlob reports whether the word as written holds *, ? or [
// outside quotes and escapes: the shell expands it to file names.
func hasUnquotedGlob(raw string) bool {
	double := false
	for i := 0; i < len(raw); i++ {
		if !double {
			if next, ok := skipShellQuote(raw, i); ok {
				i = next - 1
				continue
			}
		}
		c := raw[i]
		switch {
		case c == '\\':
			i++
		case c == '"':
			double = !double
		case !double && (c == '*' || c == '?' || c == '['):
			return true
		}
	}
	return false
}

// ── Output of a command substitution ───────────────────────────────────

// PublishDiff is a git diff whose output a step publishes. The hook scans
// the lines it adds.
type PublishDiff struct {
	// Cached is git diff --cached: the staged changes. Head is git diff
	// HEAD: staged and unstaged changes. Neither: the unstaged changes.
	Cached, Head bool
	// Paths are the pathspecs after "--"; MaybePaths are operands before
	// it, which git reads as paths when such a file exists and as
	// revisions otherwise.
	Paths, MaybePaths []string
}

// pubSubstContent adds what the command substitutions in a word publish
// to step: the files cat or < reads, the git diffs, the commit messages
// git log prints. A substitution whose
// output is not known is noted for a gh step: GitHub would show it.
func pubSubstContent(step *PublishStep, raw string) {
	for _, sub := range extractCommandSubsts(raw) {
		out, known := pubSubstOutput(sub)
		if !known {
			if step.Kind == "gh" {
				step.Unread = append(step.Unread, "the output of a command substitution in the text")
			}
			continue
		}
		for _, f := range out.files {
			addPubFile(step, f)
		}
		step.Diffs = append(step.Diffs, out.diffs...)
		step.Logs = append(step.Logs, out.logs...)
	}
}

// pubSubstOutput reads the command of a substitution: the files cat FILE
// or < FILE prints, the git diffs and git log messages it prints, or a
// command from a short
// list whose output is not file content (date, git rev-parse, ...). known
// is false for any other command.
func pubSubstOutput(text string) (out pubInput, known bool) {
	return pubSubstOutputAt(text, 0)
}

func pubSubstOutputAt(text string, depth int) (out pubInput, known bool) {
	if depth > 8 {
		return pubInput{}, false
	}
	outer, docs, ok := splitHereDocs(text)
	if !ok {
		return pubInput{}, false
	}
	// A substitution nested in a word, a here-string or an expanding
	// here-document runs too, and what it prints can reach the output:
	// cat <<< "$(cat key)" prints the key.
	nested := func(subs []string) bool {
		for _, sub := range subs {
			o, k := pubSubstOutputAt(sub, depth+1)
			if !k {
				return false
			}
			out.files = append(out.files, o.files...)
			out.diffs = append(out.diffs, o.diffs...)
			out.logs = append(out.logs, o.logs...)
		}
		return true
	}
	for _, d := range docs {
		if d.expands && !nested(d.substs()) {
			return pubInput{}, false
		}
	}
	segs := publishSegments(tokenizeShellZsh(outer))
	for i, seg := range segs {
		for _, p := range seg.pre {
			if p != "|" && p != "&&" && p != ";" && p != "\n" && p != "||" {
				return pubInput{}, false
			}
		}
		for _, t := range seg.toks {
			if t.kind == tokWord && t.unresolved && !nested(extractCommandSubsts(t.raw)) {
				return pubInput{}, false
			}
		}
		piped := i > 0 && len(seg.pre) > 0 && seg.pre[len(seg.pre)-1] == "|"
		words := commandWords(seg.toks)
		for len(words) > 0 && isPublishAssignment(words[0]) {
			words = words[1:]
		}
		redir, docIn, unknownIn := pubSegInput(seg)
		if unknownIn {
			return pubInput{}, false
		}
		if len(words) == 0 {
			if redir.value == "" || i > 0 {
				return pubInput{}, false
			}
			out.files = append(out.files, redir) // $(< FILE)
			continue
		}
		if words[0].unresolved {
			return pubInput{}, false
		}
		prog := filepath.Base(words[0].value)
		switch {
		case prog == "cat":
			_, operands := parsePubArgs(words[1:], pubArgSpec{})
			if len(operands) == 0 {
				switch {
				case redir.value != "":
					out.files = append(out.files, redir)
				case docIn || piped:
				default:
					return pubInput{}, false
				}
				continue
			}
			for _, w := range operands {
				if w.unresolved || w.value == "-" || w.value == "" {
					return pubInput{}, false
				}
				out.files = append(out.files, w)
			}
		case prog == "git":
			if d, ok := pubGitDiff(words); ok {
				out.diffs = append(out.diffs, d)
				continue
			}
			if l, ok := pubGitLog(words); ok {
				out.logs = append(out.logs, l)
				continue
			}
			if !pubHarmlessGit(words) {
				return pubInput{}, false
			}
		case pubHarmless(prog, words, piped || docIn || redir.value != ""):
			if redir.value != "" {
				out.files = append(out.files, redir) // jq . < FILE prints it
			}
		default:
			return pubInput{}, false
		}
	}
	return out, true
}

// pubSegInput returns the file a segment reads with < (a word with an
// empty value when none) and whether it reads a here-document or a
// here-string. unknown is true when it reads a file the scan cannot name.
func pubSegInput(seg pubSeg) (file shellToken, doc, unknown bool) {
	for i, t := range seg.toks {
		if t.kind != tokRedirRead || (t.fd != "" && t.fd != "0") {
			continue
		}
		switch t.value {
		case "<<", "<<-", "<<<":
			doc = true
		case "<":
			if i+1 < len(seg.toks) && seg.toks[i+1].kind == tokWord && !seg.toks[i+1].unresolved && seg.toks[i+1].value != "" {
				file = seg.toks[i+1]
			} else {
				unknown = true
			}
		default:
			unknown = true // <> and other forms
		}
	}
	return file, doc, unknown
}

// pubSafeOpts are the options of a command that print no file content and
// read no other file and no environment variable. flags take no value,
// short takes a value (attached or the next word), attached takes an
// optional value glued to it; long takes no value (--name=V is accepted,
// GNU tools reject it), longV takes one, long2 takes two. Any other
// option makes the command unknown.
type pubSafeOpts struct {
	flags, short, attached string
	long, longV, long2     []string
}

var pubHarmlessOpts = map[string]pubSafeOpts{
	"date": {flags: "uR", short: "dr", attached: "I",
		long: []string{"utc", "universal", "rfc-email", "iso-8601", "rfc-3339", "debug"}, longV: []string{"date", "reference"}},
	"pwd":    {flags: "LP"},
	"whoami": {},
	"hostname": {flags: "sfdiIAa", long: []string{"short", "fqdn", "long", "domain", "ip-address",
		"all-ip-addresses", "all-fqdns", "alias"}},
	"basename": {flags: "az", short: "s", long: []string{"multiple", "zero"}, longV: []string{"suffix"}},
	"dirname":  {flags: "z", long: []string{"zero"}},
	"uname": {flags: "asnrvmpio", long: []string{"all", "kernel-name", "nodename", "kernel-release",
		"kernel-version", "machine", "processor", "hardware-platform", "operating-system"}},
	"id":    {flags: "gGnruzZa", long: []string{"group", "groups", "name", "real", "user", "zero", "context"}},
	"nproc": {long: []string{"all"}, longV: []string{"ignore"}},
	"seq":   {flags: "w", short: "fs", long: []string{"equal-width"}, longV: []string{"format", "separator"}},
	"head": {flags: "qvz", short: "nc", long: []string{"quiet", "silent", "verbose", "zero-terminated"},
		longV: []string{"lines", "bytes"}},
	"tail": {flags: "qvzfF", short: "nc", long: []string{"quiet", "silent", "verbose", "zero-terminated", "follow", "retry"},
		longV: []string{"lines", "bytes"}},
	"wc": {flags: "clmwL", long: []string{"bytes", "chars", "lines", "words", "max-line-length"}, longV: []string{"total"}},
	// Not -o, -T, --files0-from (sort prints the files it names),
	// --compress-program or --random-source.
	"sort": {flags: "bdfgiMhnRrVcCsuzm", short: "ktS", long: []string{"ignore-leading-blanks", "dictionary-order",
		"ignore-case", "general-numeric-sort", "ignore-nonprinting", "month-sort", "human-numeric-sort", "numeric-sort",
		"random-sort", "reverse", "version-sort", "check", "stable", "unique", "zero-terminated", "merge", "debug"},
		longV: []string{"key", "field-separator", "buffer-size", "parallel", "sort"}},
	"uniq": {flags: "cdDiuz", short: "fsw", long: []string{"count", "repeated", "all-repeated", "ignore-case", "unique",
		"zero-terminated", "group"}, longV: []string{"skip-fields", "skip-chars", "check-chars"}},
	"tr": {flags: "cCdst", long: []string{"complement", "delete", "squeeze-repeats", "truncate-set1"}},
	"cut": {flags: "nsz", short: "bcfd", long: []string{"complement", "only-delimited", "zero-terminated"},
		longV: []string{"bytes", "characters", "fields", "delimiter", "output-delimiter"}},
	// Not -f/--from-file (a JSON file is a valid program), -L (modules),
	// --rawfile, --slurpfile, --args or --jsonargs.
	"jq": {flags: "rjacnesRCMSh", long: []string{"raw-output", "join-output", "ascii-output", "compact-output",
		"null-input", "exit-status", "slurp", "raw-input", "color-output", "monochrome-output", "sort-keys", "tab",
		"seq", "stream", "stream-errors", "raw-output0", "unbuffered"}, longV: []string{"indent"},
		long2: []string{"arg", "argjson"}},
}

// pubSafeOperands reads words with the options of o. ok is false at an
// option o does not list.
func pubSafeOperands(words []shellToken, o pubSafeOpts) (operands []shellToken, ok bool) {
	for i := 0; i < len(words); i++ {
		v := words[i].value
		switch {
		case words[i].unresolved && strings.HasPrefix(words[i].raw, "-"):
			return nil, false
		case v == "--":
			return append(operands, words[i+1:]...), true
		case !strings.HasPrefix(v, "-") || v == "-":
			operands = append(operands, words[i])
		case strings.HasPrefix(v, "--"):
			name, _, eq := strings.Cut(v[2:], "=")
			switch {
			case slices.Contains(o.long, name):
			case slices.Contains(o.longV, name):
				if !eq {
					i++
				}
			case slices.Contains(o.long2, name) && !eq:
				i += 2
			default:
				return nil, false
			}
		default:
			for j := 1; j < len(v); j++ {
				c := v[j]
				switch {
				case strings.IndexByte(o.flags, c) >= 0:
					continue
				case strings.IndexByte(o.attached, c) >= 0:
				case strings.IndexByte(o.short, c) >= 0:
					if j+1 == len(v) {
						i++
					}
				default:
					return nil, false
				}
				break
			}
		}
	}
	return operands, true
}

// pubJqOutside matches a jq program that reads the environment or a
// module file: env, $ENV, import, include.
var pubJqOutside = lazyRegexp(`(^|[^A-Za-z0-9_.])(env|ENV|import|include|modulemeta|get_search_list)([^A-Za-z0-9_]|$)`)

// pubHarmless reports whether a command prints no file content: date, pwd,
// whoami, hostname, basename, dirname, echo or printf of literal words,
// jq or a text filter on standard input. Each takes only the options in
// pubHarmlessOpts.
func pubHarmless(prog string, words []shellToken, stdin bool) bool {
	switch prog {
	case "true", "false":
		return true
	case "echo", "printf":
		for _, w := range words[1:] {
			if w.unresolved {
				return false
			}
		}
		return true
	}
	o, known := pubHarmlessOpts[prog]
	if !known {
		return false
	}
	operands, ok := pubSafeOperands(words[1:], o)
	if !ok {
		return false
	}
	switch prog {
	case "date":
		for _, w := range operands {
			if !strings.HasPrefix(w.value, "+") {
				return false // MMDDhhmm sets the clock
			}
		}
		return true
	case "basename", "dirname", "id", "seq":
		return true
	case "head", "tail", "wc", "sort", "uniq", "cut":
		return stdin && len(operands) == 0
	case "tr":
		return stdin && len(operands) <= 2
	case "jq":
		// The filter only; another operand is a file.
		if len(operands) > 1 {
			return false
		}
		return len(operands) == 0 || !operands[0].unresolved && !pubJqOutside.MatchString(operands[0].value)
	}
	return len(operands) == 0
}

// pubGitConfigSafe are the configuration keys, or their sections, whose
// value holds no credential. remote.*.url, http.*.extraheader,
// credential.* and url.* can, and so can the keys pubGitConfigURL names
// inside a safe section.
var pubGitConfigSafe = []string{"user.name", "user.email", "core.", "init.", "branch.", "pull.", "push.",
	"merge.", "rebase.", "commit.", "color.", "diff.", "log.", "advice."}

// pubGitConfigURL reports whether git reads the value of the configuration
// key (lower case) as a remote: a remote name or a URL, and a URL may carry
// a user and a token (https://user:TOKEN@host/repo). branch.NAME.remote and
// branch.NAME.pushRemote take a URL as well as a name (git 2.56: git fetch
// on the branch connects to it), so they sit in the "branch." section
// pubGitConfigSafe allows but print a credential URL as readily as
// remote.NAME.url does.
func pubGitConfigURL(key string) bool {
	section, rest, _ := strings.Cut(key, ".")
	_, name, sub := strings.Cut(rest, ".")
	if !sub {
		name = rest
	}
	switch section {
	case "remote":
		return true // remote.NAME.url, pushurl, remote.pushdefault
	case "branch":
		return name == "remote" || name == "pushremote"
	}
	return false
}

// pubGitFormatSafe reports whether a git log format prints no commit
// message: hashes, names, dates, refs, colors and padding.
func pubGitFormatSafe(f string) bool {
	for i := 0; i < len(f); i++ {
		if f[i] != '%' {
			continue
		}
		i++
		if i >= len(f) {
			return false
		}
		rest := f[i:]
		switch {
		case strings.IndexByte("HhTtPpnm%dD", f[i]) >= 0:
		case (f[i] == 'a' || f[i] == 'c') && len(rest) > 1 && strings.IndexByte("nNeElLdDrtiIsh", rest[1]) >= 0:
			i++
		case f[i] == 'G' && len(rest) > 1 && strings.IndexByte("?GSKFP", rest[1]) >= 0:
			i++
		case f[i] == 'x' && len(rest) > 2:
			i += 2
		case f[i] == 'C', f[i] == '<', f[i] == '>', f[i] == '|', strings.HasPrefix(rest, "w("),
			strings.HasPrefix(rest, "(describe"), strings.HasPrefix(rest, "(decorate"):
			// A color, padding, wrapping, describe or decorate: the
			// text up to ')' or the color name is no message.
		default:
			return false // %s, %b, %B, %N, %gs, %(trailers) ...
		}
	}
	return true
}

// pubHarmlessGit reports whether a git command prints no file content and
// no credential: rev-parse, describe, branch --show-current, git remote
// with no argument (the remote names), config --get of a key without
// credentials, rev-list without a commit format, shortlog --summary, log
// with a format that prints no message and no option that prints changes.
//
// A command that prints the URL of a remote is not harmless: the URL is
// configuration text, and a token is often written into it
// (https://user:TOKEN@github.com/o/r.git). git remote get-url, remote -v,
// remote show and ls-remote --get-url print it, and so does config --get
// of the keys that hold one (pubGitConfigURL).
func pubHarmlessGit(words []shellToken) bool {
	if len(words) < 2 {
		return false
	}
	args := words[2:]
	switch words[1].value {
	case "rev-parse", "describe", "symbolic-ref", "show-ref", "name-rev", "version":
		return true
	case "rev-list":
		for _, w := range args {
			for _, bad := range []string{"--pretty", "--format", "--header", "--oneline"} {
				if strings.HasPrefix(w.value, bad) {
					return false
				}
			}
		}
		return true
	case "branch":
		return len(args) == 1 && args[0].value == "--show-current"
	case "remote":
		// Bare git remote prints the names only. get-url, -v and show
		// print remote.NAME.url, add and set-url carry it in their words.
		return len(args) == 0
	case "config":
		if len(args) < 2 || args[0].value != "--get" && args[0].value != "get" {
			return false
		}
		for _, w := range args[1 : len(args)-1] {
			if !slices.Contains([]string{"--global", "--local", "--system", "--worktree", "--null", "-z", "--bool", "--int", "--path"}, w.value) {
				return false // --file and --blob read another file
			}
		}
		key := strings.ToLower(args[len(args)-1].value)
		if pubGitConfigURL(key) {
			return false
		}
		for _, p := range pubGitConfigSafe {
			if key == p || strings.HasSuffix(p, ".") && strings.HasPrefix(key, p) {
				return !args[len(args)-1].unresolved
			}
		}
		return false
	case "shortlog":
		summary := false
		for _, w := range args {
			v := w.value
			switch {
			case strings.HasPrefix(v, "--format"), strings.HasPrefix(v, "--pretty"):
				return false
			case v == "--summary", len(v) > 1 && v[0] == '-' && v[1] != '-' && strings.Contains(v, "s"):
				summary = true
			}
		}
		return summary
	case "log":
		format := false
		for _, w := range args {
			v := w.value
			if !strings.HasPrefix(v, "-") || v == "-" {
				continue
			}
			f, isFormat := strings.CutPrefix(v, "--format=")
			if !isFormat {
				for _, p := range []string{"--pretty=format:", "--pretty=tformat:"} {
					if g, ok := strings.CutPrefix(v, p); ok {
						f, isFormat = g, true
					}
				}
			}
			switch {
			case isFormat:
				if w.unresolved || !pubGitFormatSafe(f) {
					return false
				}
				format = true
			case strings.HasPrefix(v, "--format"), strings.HasPrefix(v, "--pretty"), v == "--oneline":
				return false
			case pubLogPrintsChanges(v):
				return false
			}
		}
		return format // the default format prints each message
	}
	return false
}

// pubGitDiff reads git diff [--cached|--staged] [HEAD] [-- PATH...] with
// options that change only how the diff is printed.
func pubGitDiff(words []shellToken) (PublishDiff, bool) {
	var d PublishDiff
	if len(words) < 2 || words[1].value != "diff" {
		return d, false
	}
	args := words[2:]
	for i := 0; i < len(args); i++ {
		w := args[i]
		v := w.value
		switch {
		case w.unresolved:
			return d, false
		case v == "--":
			for _, p := range args[i+1:] {
				if p.unresolved {
					return d, false
				}
				d.Paths = append(d.Paths, p.value)
			}
			return d, true
		case v == "--cached" || v == "--staged":
			d.Cached = true
		case v == "--no-color" || v == "--color" || strings.HasPrefix(v, "--color=") || v == "--no-ext-diff" ||
			v == "--minimal" || v == "--patience" || v == "--histogram" || v == "-w" || v == "-b" ||
			strings.HasPrefix(v, "--ignore-") || strings.HasPrefix(v, "-U") || strings.HasPrefix(v, "--unified=") ||
			v == "--no-prefix" || v == "-p" || v == "--patch" || v == "-u" || v == "--text" || v == "-a":
		case strings.HasPrefix(v, "-"):
			return d, false
		case v == "HEAD":
			d.Head = true
		case strings.ContainsAny(v, "@^~:") || strings.Contains(v, ".."):
			return d, false
		default:
			d.MaybePaths = append(d.MaybePaths, v)
		}
	}
	return d, true
}

// pubGitLogValueOpts are the options of git log that take the next word as
// their value when no "=" is written.
var pubGitLogValueOpts = []string{"--max-count", "--skip", "--author", "--committer", "--grep", "--grep-reflog",
	"--since", "--until", "--after", "--before", "--since-as-filter", "--date", "--encoding", "--min-parents",
	"--max-parents", "--decorate-refs", "--decorate-refs-exclude"}

// pubGitLog reads git log [OPTIONS] [REV...] [-- PATH...] and git show
// -s|--no-patch [OPTIONS] [REV...] that print commit messages and no
// changes. Options that filter commits are left out, so the log read is the
// same or larger. ok is false for any other git command, an option that
// prints changes or selects refs (--all), or a word built from a variable.
func pubGitLog(words []shellToken) (PublishLog, bool) {
	var l PublishLog
	if len(words) < 2 || words[1].unresolved || words[1].raw != words[1].value {
		return l, false
	}
	show := words[1].value == "show"
	if !show && words[1].value != "log" {
		return l, false
	}
	noPatch := false
	args := words[2:]
	for i := 0; i < len(args); i++ {
		w := args[i]
		v := w.value
		switch {
		case w.unresolved:
			return l, false
		case v == "--":
			i = len(args) // paths only narrow the log
		case v == "-s" || v == "--no-patch" || v == "--quiet":
			noPatch = true
		case v == "-n" || slices.Contains(pubGitLogValueOpts, v):
			if i+1 >= len(args) || args[i+1].unresolved {
				return l, false
			}
			i++
			if v == "-n" || v == "--max-count" {
				l.Max = pubAtoi(args[i].value)
			}
		case strings.HasPrefix(v, "--max-count="):
			l.Max = pubAtoi(strings.TrimPrefix(v, "--max-count="))
		case strings.HasPrefix(v, "-n") && pubAtoi(v[2:]) > 0:
			l.Max = pubAtoi(v[2:])
		case len(v) > 1 && v[0] == '-' && pubAtoi(v[1:]) > 0:
			l.Max = pubAtoi(v[1:])
		case strings.HasPrefix(v, "-"):
			if pubLogPrintsChanges(v) || slices.Contains([]string{"--all", "--branches", "--tags", "--remotes",
				"--glob", "--exclude", "--reflog", "-g", "--walk-reflogs", "--stdin", "--alternate-refs"}, strings.SplitN(v, "=", 2)[0]) {
				return l, false
			}
		default:
			l.Revs = append(l.Revs, v)
		}
	}
	if show {
		if !noPatch {
			return l, false
		}
		l.NoWalk = true
	}
	return l, true
}

func pubAtoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' || n > 1<<20 {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// pubLogPrintsChanges reports whether the git log option v prints the
// changes of a commit, not only its message.
func pubLogPrintsChanges(v string) bool {
	if strings.HasPrefix(v, "--") {
		for _, bad := range []string{"--patch", "--stat", "--numstat", "--shortstat", "--dirstat", "--cc", "--unified",
			"--raw", "--full-diff", "--binary", "--word-diff", "--color-words", "--combined", "--diff-merges", "--remerge-diff",
			"--summary", "--ext-diff", "--textconv", "--line-prefix", "--output"} {
			if strings.HasPrefix(v, bad) {
				return true
			}
		}
		return false
	}
	return strings.ContainsAny(v[1:], "pucmLUSG")
}

// ── Variables ───────────────────────────────────────────────────────────

// pubMaxAlts is the number of readings of one command made from the
// values of its variables. More leaves the words unresolved.
const pubMaxAlts = 16

// pubVars are the variables a command assigns literal values to before it
// uses them: NAME=VALUE, the words of a for loop, export NAME=VALUE. A
// name assigned more than once, read, or unset is dropped and stays
// unresolved.
type pubVars struct {
	vals    map[string][]string
	dropped map[string]bool
}

func newPubVars() *pubVars {
	return &pubVars{vals: map[string][]string{}, dropped: map[string]bool{}}
}

func (v *pubVars) clone() *pubVars {
	return &pubVars{vals: maps.Clone(v.vals), dropped: maps.Clone(v.dropped)}
}

func (v *pubVars) set(name string, vals []string, ok bool) {
	if _, seen := v.vals[name]; seen || v.dropped[name] || !ok || assignSpecialName(name) {
		v.drop(name)
		return
	}
	v.vals[name] = vals
}

func (v *pubVars) drop(name string) {
	delete(v.vals, name)
	v.dropped[name] = true
}

// assign records the assignments NAME=VALUE.
func (v *pubVars) assign(words []shellToken) {
	for _, w := range words {
		name, rawVal, _ := strings.Cut(w.raw, "=")
		if !w.unresolved {
			_, val, _ := strings.Cut(w.value, "=")
			v.set(name, []string{val}, true)
			continue
		}
		alts, ok := v.expandRaw(rawVal, false)
		var vals []string
		for _, a := range alts {
			vals = append(vals, a...)
		}
		v.set(name, vals, ok && len(vals) > 0)
	}
}

// loop records the variable of for NAME in WORDS.
func (v *pubVars) loop(words []shellToken) {
	name := words[0].value
	if len(words) < 2 || words[1].value != "in" {
		v.drop(name)
		return
	}
	var vals []string
	for _, w := range expandBraceWords(words[2:]) {
		if !w.unresolved {
			vals = append(vals, w.value)
			continue
		}
		alts, ok := v.expandRaw(w.raw, true)
		if !ok {
			v.drop(name)
			return
		}
		for _, a := range alts {
			vals = append(vals, a...)
		}
	}
	v.set(name, vals, len(vals) > 0 && len(vals) <= pubMaxAlts)
}

// builtin reads a builtin that assigns or drops variables: export,
// declare, local, typeset and readonly with NAME=VALUE; read, unset,
// mapfile, readarray and getopts. It reports whether words were one.
func (v *pubVars) builtin(words []shellToken) bool {
	if words[0].unresolved || words[0].raw != words[0].value {
		return false
	}
	switch words[0].value {
	case "export", "declare", "local", "typeset", "readonly":
		for _, w := range words[1:] {
			if isPublishAssignment(w) {
				v.assign([]shellToken{w})
			} else if !strings.HasPrefix(w.value, "-") {
				v.drop(w.value)
			}
		}
		return true
	case "read", "unset", "mapfile", "readarray", "getopts", "let":
		for _, w := range words[1:] {
			if !strings.HasPrefix(w.value, "-") {
				v.drop(w.value)
			}
		}
		return true
	}
	return false
}

// resolve returns the readings of words with each variable the command
// assigned replaced by its value, as the shell splits it: one reading
// for each combination of the values of loop variables. A word with any
// other expansion stays unresolved.
func (v *pubVars) resolve(words []shellToken) [][]shellToken {
	alts := [][]shellToken{nil}
	for _, w := range words {
		var choices [][]string
		if w.unresolved || strings.HasPrefix(w.raw, "~+") {
			if c, ok := v.expandRaw(w.raw, true); ok {
				choices = c
			}
		}
		if choices == nil {
			for k := range alts {
				alts[k] = append(alts[k], w)
			}
			continue
		}
		var next [][]shellToken
		for _, a := range alts {
			for _, c := range choices {
				n := slices.Clone(a)
				for _, f := range c {
					n = append(n, shellToken{kind: tokWord, value: f, raw: w.raw, marked: f})
				}
				next = append(next, n)
			}
		}
		if len(next) > pubMaxAlts {
			return [][]shellToken{words}
		}
		alts = next
	}
	return alts
}

// pubRawPart is a piece of a word as written: literal text, or a use of a
// variable inside or outside double quotes.
type pubRawPart struct {
	lit    string
	name   string
	quoted bool
}

// parsePubRaw splits a word as written into literal text and variable
// uses. ok is false for any other expansion: a substitution, ${NAME...}
// with an operator, $1, $@, $'...'. "~+" at the start is $PWD.
func parsePubRaw(raw string) (parts []pubRawPart, ok bool) {
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			parts = append(parts, pubRawPart{lit: lit.String()})
			lit.Reset()
		}
	}
	double := false
	if strings.HasPrefix(raw, "~+") && (len(raw) == 2 || raw[2] == '/') {
		parts = append(parts, pubRawPart{name: "PWD", quoted: true})
		raw = raw[2:]
	}
	for i := 0; i < len(raw); i++ {
		if !double {
			if next, closed, ok := skipShellQuoteEnd(raw, i); ok {
				if raw[i] == '$' || !closed {
					return nil, false
				}
				lit.WriteString(raw[i+1 : next-1])
				i = next - 1
				continue
			}
		}
		c := raw[i]
		switch {
		case c == '"':
			double = !double
		case c == '\\':
			if i+1 >= len(raw) {
				return nil, false
			}
			n := raw[i+1]
			i++
			if n == '\n' {
				continue
			}
			if double && !strings.ContainsRune("$`\"\\", rune(n)) {
				lit.WriteByte('\\')
			}
			lit.WriteByte(n)
		case c == '`':
			return nil, false
		case c == '$':
			rest := raw[i+1:]
			name := ""
			switch {
			case strings.HasPrefix(rest, "{"):
				end := strings.IndexByte(rest, '}')
				if end < 0 {
					return nil, false
				}
				name = rest[1:end]
				i += end + 1
			default:
				n := 0
				for n < len(rest) && (rest[n] == '_' || rest[n] >= 'A' && rest[n] <= 'Z' || rest[n] >= 'a' && rest[n] <= 'z' || n > 0 && rest[n] >= '0' && rest[n] <= '9') {
					n++
				}
				if n == 0 {
					if rest == "" || (double && rest == "\"") {
						lit.WriteByte('$')
						continue
					}
					return nil, false
				}
				name = rest[:n]
				i += n
			}
			if name == "" || !pubNameRe.MatchString(name) {
				return nil, false
			}
			flush()
			parts = append(parts, pubRawPart{name: name, quoted: double})
		default:
			lit.WriteByte(c)
		}
	}
	if double {
		return nil, false
	}
	flush()
	return parts, true
}

var pubNameRe = lazyRegexp(`^[A-Za-z_][A-Za-z0-9_]*$`)

// expandRaw returns the readings of a word as written, each a list of
// fields. split splits the value of an unquoted variable at white space,
// as the shell does for a command word.
func (v *pubVars) expandRaw(raw string, split bool) ([][]string, bool) {
	parts, ok := parsePubRaw(raw)
	if !ok {
		return nil, false
	}
	combos := [][]string{nil} // the value chosen for each variable part
	for _, p := range parts {
		if p.name == "" {
			continue
		}
		vals, ok := v.vals[p.name]
		if !ok {
			if p.name != "PWD" || v.dropped["PWD"] {
				return nil, false
			}
			vals = []string{"."}
		}
		var next [][]string
		for _, c := range combos {
			for _, val := range vals {
				next = append(next, append(slices.Clone(c), val))
			}
		}
		if len(next) > pubMaxAlts {
			return nil, false
		}
		combos = next
	}
	var out [][]string
	for _, c := range combos {
		var fields []string
		cur, have := "", false
		k := 0
		for _, p := range parts {
			if p.name == "" {
				cur, have = cur+p.lit, true
				continue
			}
			val := c[k]
			k++
			if p.quoted || !split {
				cur, have = cur+val, true
				continue
			}
			f := strings.Fields(val)
			if len(f) == 0 {
				continue
			}
			if strings.TrimLeft(val, " \t\n") != val && have {
				fields = append(fields, cur)
				cur, have = "", false
			}
			for n, x := range f {
				if n > 0 {
					fields = append(fields, cur)
					cur = ""
				}
				cur, have = cur+x, true
			}
			if strings.TrimRight(val, " \t\n") != val {
				fields = append(fields, cur)
				cur, have = "", false
			}
		}
		if have || !split {
			fields = append(fields, cur)
		}
		out = append(out, fields)
	}
	return out, true
}
