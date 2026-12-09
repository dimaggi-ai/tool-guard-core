package engine

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// This file holds the pure half of the publish-content scan of `tg hook`:
// ReadPublishCommand reads a shell command for the parts that stage, commit,
// push or upload content to GitHub, and ScanPublishFile looks for keys in one
// file's content. The hook (cmd/tg/hook_publish_scan.go) reads the files and
// runs git between the two. Nothing here reads a file or starts a process.

// PublishFinding is one key in a known provider format that ScanPublishFile
// found. It names the file and the gitleaks rule, never the key.
type PublishFinding struct {
	File string `json:"file"`
	Rule string `json:"rule"`
}

// publishExcludedRules are the provider rules ScanPublishFile does not
// report. It is the exclude_rules list of coding_agent_secret_commands.yaml:
// formats that are not keys on their own (an AWS key id, a JWT) or that
// match ordinary command text (curl auth, the Sourcegraph rule).
var publishExcludedRules = []string{
	"aws-access-token", "yandex-aws-access-token", "jwt", "jwt-base64",
	"curl-auth-user", "curl-auth-header", "sourcegraph-access-token",
}

// publishPaths holds the paths of the gitleaks global allowlist
// (third_party/gitleaks/gitleaks.toml [allowlist] paths) in two groups.
// thirdParty are lock files, go.sum, vendored and installed code: content an
// agent does not write. binary are the file name extensions of images,
// fonts, office documents, archives and programs (the patterns that are an
// extension alone). A file name is the agent's choice, so a binary name
// alone does not skip a file: the content must be binary too.
type publishPaths struct {
	thirdParty, binary []*regexp.Regexp
}

var publishGlobalPaths = sync.OnceValue(func() publishPaths {
	var out publishPaths
	for _, a := range secretGlobalAllowlists {
		for _, p := range a.Paths {
			re := regexp.MustCompile(p)
			if strings.HasPrefix(p, `(?i)\.`) || strings.HasPrefix(p, `\.`) {
				out.binary = append(out.binary, re)
			} else {
				out.thirdParty = append(out.thirdParty, re)
			}
		}
	}
	return out
})

// PublishBinaryProbe is the number of leading bytes in which a NUL byte
// marks content as binary, as git reads it.
const PublishBinaryProbe = 8000

// PublishSkip reports whether the publish scan skips the file at path whose
// content starts with head. It skips a file on the third-party part of the
// gitleaks global path allowlist (lock files, vendored code) whatever its
// content, and a file with an image, font, document or program extension
// only when head has a NUL byte in its first PublishBinaryProbe bytes. A
// text file with an image name is scanned. PublishSkip(path, nil) answers
// for the path alone, before the file is read.
func PublishSkip(path string, head []byte) bool {
	slash := filepath.ToSlash(path)
	paths := publishGlobalPaths()
	for _, re := range paths.thirdParty {
		if re.MatchString(slash) {
			return true
		}
	}
	if len(head) > PublishBinaryProbe {
		head = head[:PublishBinaryProbe]
	}
	if !slices.Contains(head, 0) {
		return false
	}
	for _, re := range paths.binary {
		if re.MatchString(slash) {
			return true
		}
	}
	return false
}

// ScanPublishFile returns the keys in a known provider format in text, the
// content of the file at path that a command would publish. It runs the
// pinned gitleaks rules of class provider, without the rules in
// publishExcludedRules, and reads at most 1 MiB of text. Binary content is
// scanned too. skipped is true, and there are no findings, when
// PublishSkip(path, text) is true. path is the file's path as the findings
// name it, relative to the repository for a file in one.
func ScanPublishFile(path, text string) (findings []PublishFinding, skipped bool) {
	if PublishSkip(path, []byte(text[:min(len(text), PublishBinaryProbe)])) {
		return nil, true
	}
	if text == "" {
		return nil, false
	}
	for _, f := range classifySecrets(text, maximumSecretMaxBytes).Findings {
		if f.Class != "provider" || slices.Contains(publishExcludedRules, f.RuleID) {
			continue
		}
		findings = append(findings, PublishFinding{File: path, Rule: f.RuleID})
	}
	return findings, false
}

// PublishCommand is what ReadPublishCommand finds in one shell command.
type PublishCommand struct {
	// Steps are the parts of the command that publish content, in order.
	Steps []PublishStep
}

// PublishStep is one git add, git commit, git push or gh upload of a
// command.
type PublishStep struct {
	// Kind is "git-add" (git add or git stage), "git-commit", "git-push" or
	// "gh" (gh gist create or edit, gh release create, upload or edit, gh
	// api).
	Kind string
	// Dirs are the directories the step runs in, in the order they apply:
	// the operand of each cd before it, then each git -C. A relative one is
	// read under the one before it, the first under the directory of the
	// call. A leading "~" stands for the home directory.
	Dirs []string
	// Paths are the pathspec operands of git add or git commit, as written.
	Paths []string
	// Files are files whose whole content the step publishes: gh operands,
	// --notes-file, --input, -F name=@FILE and git commit -F.
	Files []string
	// All is git add -A or --all, or git commit -a or --all.
	All bool
	// Update is git add -u or --update: tracked files only.
	Update bool
	// Force is git add -f or --force: ignored files too.
	Force bool
	// Revs are what git push sends besides HEAD: the source of each refspec.
	Revs []string
	// DirUnknown is true when the directory of the step cannot be read
	// from the command text: a cd with a variable, pushd, a subshell. The
	// step is then not scanned.
	DirUnknown bool
	// Unread names content the step publishes that the text does not show:
	// standard input, an operand built from a variable, xargs.
	Unread []string
}

// pubSeg is one simple command of a command line, with the separator that
// ends it and the number of open parentheses before it.
type pubSeg struct {
	toks  []shellToken
	next  string
	depth int
}

func publishSegments(toks []shellToken) []pubSeg {
	var segs []pubSeg
	var cur []shellToken
	depth, start := 0, 0
	flush := func(next string) {
		if len(cur) > 0 {
			segs = append(segs, pubSeg{cur, next, start})
		}
		cur = nil
	}
	for _, t := range toks {
		if t.kind != tokSep {
			if cur == nil {
				start = depth
			}
			cur = append(cur, t)
			continue
		}
		flush(t.value)
		switch t.value {
		case "(":
			depth++
		case ")":
			if depth > 0 {
				depth--
			}
		}
	}
	flush("")
	return segs
}

// ReadPublishCommand reads cmd for the git and gh commands that publish
// content to GitHub. It reads the text only: a command run through sh -c,
// eval or a git alias is not read.
func ReadPublishCommand(cmd string) PublishCommand {
	var out PublishCommand
	var dirs []string
	dirUnknown := false
	for _, seg := range publishSegments(tokenizeShellZsh(cmd)) {
		words := commandWords(seg.toks)
		// A reserved word or "{" before the command: `then git push`,
		// `{ git add -A`, `! git push`. keyword is true for a word that
		// makes the command conditional or repeated.
		keyword := false
		for len(words) > 0 && words[0].value == words[0].raw {
			w := words[0].value
			if !slices.Contains(publishReservedWords, w) {
				break
			}
			keyword = keyword || w != "{"
			words = words[1:]
			if w == "coproc" && len(words) > 1 && words[1].value == "{" {
				words = words[1:] // coproc NAME { ...
			}
		}
		lead := 0
		for lead < len(words) && isPublishAssignment(words[lead]) {
			lead++
		}
		gitEnv := false
		for _, w := range words[:lead] {
			gitEnv = gitEnv || strings.HasPrefix(w.raw, "GIT_")
		}
		words = words[lead:]
		if len(words) == 0 {
			continue
		}
		vals := wordValues(words)
		inner, _ := unwrapShellWrappers(vals)
		peeled := words[:len(words)-len(inner)]
		words = words[len(words)-len(inner):]
		viaXargs, chdir, viaEnv := false, false, false
		for _, w := range peeled {
			viaXargs = viaXargs || filepath.Base(w.value) == "xargs"
			viaEnv = viaEnv || filepath.Base(w.value) == "env"
			gitEnv = gitEnv || strings.HasPrefix(w.value, "GIT_") && strings.Contains(w.value, "=")
			// env -C DIR, env --chdir=DIR, sudo -D DIR, sudo --chdir DIR
			// and chroot run the command in another directory. -C is a
			// directory only for env: sudo -C takes a file descriptor
			// number and doas -C a configuration file.
			switch v := w.value; {
			case v == "-C" && viaEnv, v == "-D" || v == "-R" || v == "--chdir" || v == "--chroot",
				strings.HasPrefix(v, "--chdir="), strings.HasPrefix(v, "--chroot="),
				filepath.Base(v) == "chroot":
				chdir = true
			}
		}
		if len(words) == 0 || words[0].unresolved {
			continue
		}
		switch filepath.Base(words[0].value) {
		case "cd":
			d, ok := publishCdTarget(words[1:])
			if !ok || seg.next != "&&" || seg.depth > 0 || len(peeled) > 0 || keyword {
				dirUnknown = true
				continue
			}
			dirs = append(dirs, d)
			continue
		case "pushd", "popd":
			dirUnknown = true
			continue
		case "git":
			if step, ok := readGitPublish(words); ok {
				step.Dirs = append(slices.Clone(dirs), step.Dirs...)
				step.DirUnknown = step.DirUnknown || dirUnknown || gitEnv || chdir
				if viaXargs {
					step.Unread = append(step.Unread, "operands from xargs")
				}
				out.Steps = append(out.Steps, step)
			}
		case "gh":
			if step, ok := readGhPublish(words); ok {
				step.Dirs = slices.Clone(dirs)
				step.DirUnknown = dirUnknown || chdir
				if viaXargs {
					step.Unread = append(step.Unread, "operands from xargs")
				}
				out.Steps = append(out.Steps, step)
			}
		}
	}
	return out
}

// publishReservedWords are the shell words that may stand before a command
// in its segment.
var publishReservedWords = []string{"{", "!", "if", "then", "else", "elif", "do", "while", "until", "coproc"}

// isPublishAssignment reports whether w is NAME=VALUE before a command. The
// value may be quoted or hold a variable: FOO="1", GIT_DIR=$D.
func isPublishAssignment(w shellToken) bool {
	name, _, ok := strings.Cut(w.raw, "=")
	if !ok || name == "" {
		return false
	}
	for j := 0; j < len(name); j++ {
		c := name[j]
		if c != '_' && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (j == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// publishQuotedTilde reports whether w starts with a "~" that was quoted or
// escaped: the shell does not expand it, so it names a directory called "~".
func publishQuotedTilde(w shellToken) bool {
	return strings.HasPrefix(w.value, "~") && !strings.HasPrefix(w.raw, "~")
}

// publishCdTarget returns the directory of cd ARGS when it is one literal
// word: not "-", not a variable, not ~user.
func publishCdTarget(args []shellToken) (string, bool) {
	for len(args) > 0 && (args[0].value == "-P" || args[0].value == "-L") {
		args = args[1:]
	}
	if len(args) == 1 && args[0].value == "--" {
		return "", false
	}
	if len(args) > 1 && args[0].value == "--" {
		args = args[1:]
	}
	if len(args) != 1 {
		return "", false
	}
	d := args[0]
	if d.unresolved || d.value == "" || d.value == "-" || publishQuotedTilde(d) {
		return "", false
	}
	if strings.HasPrefix(d.value, "~") && d.value != "~" && !strings.HasPrefix(d.value, "~/") {
		return "", false
	}
	return d.value, true
}

// pubOpt is one option of a command line: its name ("-m", "--message") and
// its value, if it takes one.
type pubOpt struct {
	name  string
	value shellToken
	has   bool
}

// pubArgSpec says which options of a command take a value. short holds the
// letters of short options that take the next word (or the rest of the
// word); shortAttached the letters whose value can only be attached (-S,
// -Skey); long the long names that take the next word when no "=" is
// written.
type pubArgSpec struct {
	short, shortAttached string
	long                 []string
}

// parsePubArgs splits args into options and operands, as getopt does: "--"
// ends the options, and "-" is an operand.
func parsePubArgs(args []shellToken, spec pubArgSpec) (opts []pubOpt, operands []shellToken) {
	for i := 0; i < len(args); i++ {
		w := args[i]
		v := w.value
		if v == "--" {
			return opts, append(operands, args[i+1:]...)
		}
		if !strings.HasPrefix(v, "-") || v == "-" {
			operands = append(operands, w)
			continue
		}
		if strings.HasPrefix(v, "--") {
			name, value, eq := strings.Cut(v, "=")
			o := pubOpt{name: name}
			if eq {
				o.value, o.has = shellToken{kind: tokWord, value: value, unresolved: w.unresolved}, true
			} else if slices.Contains(spec.long, name[2:]) && i+1 < len(args) {
				i++
				o.value, o.has = args[i], true
			}
			opts = append(opts, o)
			continue
		}
		for j := 1; j < len(v); j++ {
			c := v[j]
			o := pubOpt{name: "-" + string(c)}
			switch {
			case strings.IndexByte(spec.short, c) >= 0:
				if j+1 < len(v) {
					o.value, o.has = shellToken{kind: tokWord, value: v[j+1:], unresolved: w.unresolved}, true
				} else if i+1 < len(args) {
					i++
					o.value, o.has = args[i], true
				}
				j = len(v)
			case strings.IndexByte(spec.shortAttached, c) >= 0:
				if j+1 < len(v) {
					o.value, o.has = shellToken{kind: tokWord, value: v[j+1:], unresolved: w.unresolved}, true
				}
				j = len(v)
			}
			opts = append(opts, o)
		}
	}
	return opts, operands
}

// readGitPublish reads git [global options] add|stage|commit|push.
func readGitPublish(words []shellToken) (PublishStep, bool) {
	var step PublishStep
	i := 1
	for i < len(words) {
		v := words[i].value
		if !strings.HasPrefix(v, "-") {
			break
		}
		switch {
		case v == "-C":
			if i+1 >= len(words) {
				return step, false
			}
			d := words[i+1]
			if d.unresolved || publishQuotedTilde(d) || (strings.HasPrefix(d.value, "~") && d.value != "~" && !strings.HasPrefix(d.value, "~/")) {
				step.DirUnknown = true
			} else if d.value != "" {
				step.Dirs = append(step.Dirs, d.value)
			}
			i += 2
		case v == "-c":
			if i+1 < len(words) && strings.HasPrefix(strings.ToLower(words[i+1].value), "core.worktree") {
				step.DirUnknown = true
			}
			i += 2
		case v == "--git-dir" || v == "--work-tree":
			step.DirUnknown = true
			i += 2
		case strings.HasPrefix(v, "--git-dir=") || strings.HasPrefix(v, "--work-tree="):
			step.DirUnknown = true
			i++
		case v == "--namespace" || v == "--config-env" || v == "--super-prefix":
			i += 2
		default:
			i++
		}
	}
	if i >= len(words) || words[i].unresolved {
		return step, false
	}
	args := words[i+1:]
	switch words[i].value {
	case "add", "stage":
		step.Kind = "git-add"
		opts, operands := parsePubArgs(args, pubArgSpec{long: []string{"chmod", "pathspec-from-file"}})
		for _, o := range opts {
			switch o.name {
			case "-A", "--all", "--no-ignore-removal":
				step.All = true
			case "-u", "--update":
				step.Update = true
			case "-f", "--force":
				step.Force = true
			case "--pathspec-from-file":
				step.Unread = append(step.Unread, "pathspecs from a file")
			}
		}
		addPubPaths(&step, operands)
	case "commit":
		step.Kind = "git-commit"
		opts, operands := parsePubArgs(args, pubArgSpec{
			short: "mFCct", shortAttached: "Su",
			long: []string{"message", "file", "reuse-message", "reedit-message", "template", "author",
				"date", "cleanup", "fixup", "squash", "trailer", "pathspec-from-file"},
		})
		for _, o := range opts {
			switch o.name {
			case "-a", "--all":
				step.All = true
			case "-F", "--file":
				if o.has {
					addPubFile(&step, o.value)
				}
			case "--pathspec-from-file":
				step.Unread = append(step.Unread, "pathspecs from a file")
			}
		}
		addPubPaths(&step, operands)
	case "push":
		step.Kind = "git-push"
		opts, operands := parsePubArgs(args, pubArgSpec{
			short: "o", long: []string{"repo", "push-option", "receive-pack", "exec", "recurse-submodules"},
		})
		for _, o := range opts {
			switch o.name {
			case "--all", "--mirror", "--branches", "--tags":
				step.Unread = append(step.Unread, "git push "+o.name+" (only HEAD and the named refs are scanned)")
			case "--recurse-submodules":
				if v := o.value.value; o.value.unresolved || (v != "check" && v != "no") {
					step.Unread = append(step.Unread, "the submodule commits of git push --recurse-submodules")
				}
			}
		}
		if len(operands) > 1 {
			for _, r := range operands[1:] {
				src, _, _ := strings.Cut(strings.TrimPrefix(r.value, "+"), ":")
				switch {
				case r.unresolved:
					step.Unread = append(step.Unread, "a refspec built from a variable")
				case src == "" || strings.HasPrefix(src, "-"):
				default:
					step.Revs = append(step.Revs, src)
				}
			}
		}
	default:
		return step, false
	}
	return step, true
}

// addPubPaths adds pathspec operands to step.
func addPubPaths(step *PublishStep, operands []shellToken) {
	for _, w := range operands {
		if w.unresolved {
			step.Unread = append(step.Unread, "a path built from a variable")
			continue
		}
		if w.value != "" {
			step.Paths = append(step.Paths, w.value)
		}
	}
}

// addPubFile adds a file whose whole content step publishes. "-" is
// standard input.
func addPubFile(step *PublishStep, w shellToken) {
	switch {
	case w.unresolved:
		step.Unread = append(step.Unread, "a file name built from a variable")
	case w.value == "-":
		step.Unread = append(step.Unread, "content from standard input")
	case w.value != "":
		step.Files = append(step.Files, w.value)
	}
}

// readGhPublish reads gh gist create|edit, gh release create|upload|edit
// and gh api.
func readGhPublish(words []shellToken) (PublishStep, bool) {
	step := PublishStep{Kind: "gh"}
	if len(words) < 2 || words[1].unresolved {
		return step, false
	}
	// gh takes the inherited -R/--repo option before the verb too:
	// gh release -R OWNER/REPO upload TAG FILE.
	for len(words) > 2 {
		v := words[2].value
		n := 0
		switch {
		case v == "-R" || v == "--repo":
			n = 2
		case strings.HasPrefix(v, "--repo="), strings.HasPrefix(v, "-R"):
			n = 1
		}
		if n == 0 || len(words) < 2+n {
			break
		}
		words = append(slices.Clone(words[:2]), words[2+n:]...)
	}
	verb := ""
	if len(words) > 2 {
		verb = words[2].value
	}
	switch words[1].value {
	case "gist":
		switch verb {
		case "create", "new":
			opts, operands := parsePubArgs(words[3:], pubArgSpec{short: "df", long: []string{"desc", "filename"}})
			_ = opts
			if len(operands) == 0 {
				step.Unread = append(step.Unread, "content from standard input")
			}
			for _, w := range operands {
				addPubFile(&step, w)
			}
		case "edit":
			opts, operands := parsePubArgs(words[3:], pubArgSpec{short: "adfr", long: []string{"add", "desc", "filename", "remove"}})
			for _, o := range opts {
				if (o.name == "-a" || o.name == "--add") && o.has {
					addPubFile(&step, o.value)
				}
			}
			// gh gist edit ID FILE replaces a gist file with the content
			// of the local FILE.
			if len(operands) > 1 {
				for _, w := range operands[1:] {
					addPubFile(&step, w)
				}
			}
		default:
			return step, false
		}
	case "release":
		var spec pubArgSpec
		switch verb {
		case "create", "new":
			spec = pubArgSpec{short: "tnFR", long: []string{"title", "notes", "notes-file", "target", "discussion-category", "notes-start-tag", "repo"}}
		case "upload":
			spec = pubArgSpec{short: "R", long: []string{"repo"}}
		case "edit":
			spec = pubArgSpec{short: "tnFR", long: []string{"title", "notes", "notes-file", "tag", "target", "discussion-category", "repo"}}
		default:
			return step, false
		}
		opts, operands := parsePubArgs(words[3:], spec)
		for _, o := range opts {
			if (o.name == "-F" || o.name == "--notes-file") && o.has {
				addPubFile(&step, o.value)
			}
		}
		if verb != "edit" && len(operands) > 1 {
			for _, w := range operands[1:] {
				// An asset may carry a display label: FILE#LABEL.
				if i := strings.IndexByte(w.value, '#'); i > 0 {
					w.value = w.value[:i]
				}
				addPubFile(&step, w)
			}
		}
	case "api":
		opts, _ := parsePubArgs(words[2:], pubArgSpec{
			short: "XHfFqtp",
			long:  []string{"method", "header", "raw-field", "field", "input", "jq", "template", "hostname", "cache", "preview"},
		})
		for _, o := range opts {
			switch {
			case o.name == "--input" && o.has:
				addPubFile(&step, o.value)
			case (o.name == "-F" || o.name == "--field") && o.has:
				if _, file, ok := strings.Cut(o.value.value, "=@"); ok {
					w := o.value
					w.value = file
					addPubFile(&step, w)
				}
			}
		}
		if len(step.Files) == 0 && len(step.Unread) == 0 {
			return step, false
		}
	default:
		return step, false
	}
	return step, true
}
