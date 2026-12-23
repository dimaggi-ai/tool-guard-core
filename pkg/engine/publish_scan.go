package engine

import (
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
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

// publishStrictRules are the rules ScanPublishStrict runs: formats with a
// fixed prefix and a fixed length that third-party and binary content does
// not hold by chance. publishStrictMarkers are their prefixes; text with
// none of them is not scanned.
var (
	publishStrictRules = []string{
		"github-pat", "github-oauth", "github-app-token", "github-refresh-token", "github-fine-grained-pat",
		"anthropic-api-key", "anthropic-admin-api-key", "openai-api-key",
	}
	publishStrictMarkers = []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "sk-ant-", "T3BlbkFJ"}
)

// ScanPublishStrict returns the keys of the strict formats (GitHub,
// Anthropic and OpenAI keys) in text, the content of a file that
// ScanPublishFile skips: a lock file, vendored code, a binary image. path
// names the file in the findings.
func ScanPublishStrict(path, text string) []PublishFinding {
	if !slices.ContainsFunc(publishStrictMarkers, func(m string) bool { return strings.Contains(text, m) }) {
		return nil
	}
	var findings []PublishFinding
	for _, f := range classifySecrets(text, maximumSecretMaxBytes).Findings {
		if slices.Contains(publishStrictRules, f.RuleID) {
			findings = append(findings, PublishFinding{File: path, Rule: f.RuleID})
		}
	}
	return findings
}

// PublishCommand is what ReadPublishCommand finds in one shell command.
type PublishCommand struct {
	// Steps are the parts of the command that publish content, in order.
	Steps []PublishStep
}

// PublishText is text that a step publishes and that the command carries in
// its own words: a --body or --notes value, a commit or tag message, a
// here-document or here-string the step reads as standard input.
type PublishText struct {
	// Name says where the text is: the option ("--body", "-m") or
	// "standard input".
	Name string
	// Text is the text. A word with an expansion the reader cannot evaluate
	// ("$(cat <<'EOF' ... EOF)") is the word as written, so the text of a
	// here-document inside it is still read.
	Text string
}

// PublishStep is one git add, git commit, git push, git tag or gh upload of
// a command.
type PublishStep struct {
	// Kind is "git-add" (git add or git stage), "git-commit", "git-push"
	// (also git send-pack and git subtree push), "git-tag" (git tag or git
	// notes with a message), "gh" (a gh command that sends text or files to
	// GitHub: gist, release, issue, pr, repo, label, api, or any gh command
	// whose words hold a key), "git-alias" (see Alias), "git-send-email"
	// (Paths are its patch files or revisions) or "unread" (a command the
	// reader cannot read that may publish: only Unread is set).
	Kind string
	// Dirs are the directories the step runs in, in the order they apply:
	// the operand of each cd before it, then each git -C. A relative one is
	// read under the one before it, the first under the directory of the
	// call. A leading "~" stands for the home directory.
	Dirs []string
	// AltDirs are the other directory lists the step may run in, read like
	// Dirs: after `cd X; cmd` the command runs in X when cd succeeded and in
	// the directory before it when cd failed.
	AltDirs [][]string
	// Paths are the pathspec operands of git add or git commit, as written.
	Paths []string
	// Files are files whose whole content the step publishes: gh operands,
	// --body-file, --notes-file, --attach, --input, -F name=@FILE, a file
	// redirected to the standard input of a step that reads it, and the
	// message file of git commit -F or git tag -F.
	Files []string
	// Texts are the texts the command carries that the step publishes.
	Texts []PublishText
	// All is git add -A or --all, or git commit -a or --all.
	All bool
	// Update is git add -u or --update: tracked files only.
	Update bool
	// Force is git add -f or --force: ignored files too.
	Force bool
	// Revs are what git push sends besides HEAD: the source of each refspec.
	Revs []string
	// RevOptions are the rev-list options for the refs git push sends that
	// the text does not name one by one: "--branches" (--all, --branches),
	// "--tags" (--tags, a refspec built from a variable), "--all" (--mirror).
	RevOptions []string
	// FollowTags is git push --follow-tags, or a git -c push.followTags
	// setting: git push also sends the annotated tags that point into the
	// commits it sends.
	FollowTags bool
	// Remote is the remote git push sends to, as written; "" when the
	// command names none (the branch's default). RemoteUnknown is true when
	// it is a URL, a path or built from a variable: what it already holds
	// is not known.
	Remote        string
	RemoteUnknown bool
	// DirUnknown is true when the directory of the step cannot be read
	// from the command text: a cd with a variable, a GIT_DIR. The step is
	// then not scanned.
	DirUnknown bool
	// Unread names content the step publishes that the text does not show:
	// standard input from a program, an operand built from a variable,
	// xargs.
	Unread []string
	// PathsUnknown is true when a pathspec of git add is built from a
	// variable, a substitution or xargs: the hook scans everything git
	// add -A would add.
	PathsUnknown bool
	// Globs are file operands with an unquoted *, ? or [ that the shell
	// expands to the names of files in the directory of the step.
	Globs []string
	// Diffs are git diffs whose output the step publishes.
	Diffs []PublishDiff
	// MaybeCreated is true when a command before the step may create a
	// file the step names: a missing file is then not known to be safe.
	MaybeCreated bool
	// Alias is the name of a git subcommand git does not have, run with
	// Kind "git-alias": the hook reads its value from git config.
	// GitPrefix are the options before it (without -C, which Dirs hold)
	// and AliasArgs the words after it, as written.
	Alias, GitPrefix, AliasArgs string
	// Logs are commits whose messages the step publishes: the message git
	// commit -C, -c or --amend reuses, the output of git log read as a
	// message or a text, the commits gh pr create --fill reads.
	Logs []PublishLog
	// SourceRevs are revisions whose commits a later step of the same
	// command may publish, because this step moves HEAD, a branch, a tag
	// or the index to them: git merge, rebase, cherry-pick, reset,
	// checkout, switch, restore --source, read-tree, branch, tag,
	// update-ref, worktree add, stash apply or pop, and pull or fetch
	// from ".". "--branches" and "--tags" stand for a revision built from
	// a variable. The hook scans the commits they hold that HEAD and the
	// remote-tracking refs do not. ReadPublishCommand clears them when no
	// step follows.
	SourceRevs []string

	// stdin is set when the step reads its standard input.
	stdin bool
	// source is set on a step that publishes nothing itself and only
	// brings content in for a later step: kind "git-revs", and a git apply
	// that changes the work tree only. ReadPublishCommand drops it when no
	// other step follows it.
	source bool
	// stash marks git stash (pubStashPush) and a git stash apply or pop
	// of the newest stash (pubStashTop).
	stash int
}

const (
	pubStashPush = 1
	pubStashTop  = 2
)

// PublishLog is a set of commits whose messages a step publishes.
type PublishLog struct {
	// Revs are the revisions as git log takes them ("HEAD" when empty).
	Revs []string
	// Max is the number of commits read; 0 is the scan's own cap.
	Max int
	// NoWalk reads the named commits only, not their history.
	NoWalk bool
	// Fill is gh pr create --fill: the commits of Revs that the base
	// branch does not hold. Base is the --base value, "" for the default
	// branch, which the hook looks up among the remote-tracking refs.
	Fill bool
	Base string
}

// pubSeg is one simple command of a command line: its tokens, the separator
// that ends it, the number of open parentheses before it, and every
// separator between the command before it and this one.
type pubSeg struct {
	toks  []shellToken
	next  string
	depth int
	pre   []string
}

func publishSegments(toks []shellToken) []pubSeg {
	var segs []pubSeg
	var cur []shellToken
	var pending []string
	depth, start := 0, 0
	flush := func(next string) {
		if len(cur) > 0 {
			segs = append(segs, pubSeg{cur, next, start, pending})
			pending = nil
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
		pending = append(pending, t.value)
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

// pubMaxDirLists is the number of directory lists a step may have. More
// makes its directory unknown.
const pubMaxDirLists = 16

// pubDirs is the set of directory lists the shell may be in.
type pubDirs struct {
	lists   [][]string
	unknown bool
}

func (d pubDirs) with(dir string) pubDirs {
	out := pubDirs{unknown: d.unknown}
	for _, l := range d.lists {
		out.lists = append(out.lists, append(slices.Clone(l), dir))
	}
	return out
}

func (d pubDirs) union(o pubDirs) pubDirs {
	out := pubDirs{unknown: d.unknown || o.unknown}
	seen := map[string]bool{}
	for _, l := range append(slices.Clone(d.lists), o.lists...) {
		k := strings.Join(l, "\x00")
		if seen[k] {
			continue
		}
		seen[k] = true
		out.lists = append(out.lists, l)
	}
	if len(out.lists) > pubMaxDirLists {
		out.lists = out.lists[:1]
		out.unknown = true
	}
	return out
}

// pubFrame is the directory state of the shell or of one subshell.
type pubFrame struct {
	cur pubDirs
	// restore is the state that joins cur when the && list ends: the
	// directory before a cd whose failure skips the rest of the list.
	restore *pubDirs
	pushd   []pubDirs
}

func (f *pubFrame) endList() {
	if f.restore != nil {
		f.cur = f.cur.union(*f.restore)
		f.restore = nil
	}
}

// ReadPublishCommand reads cmd for the git and gh commands that publish
// content to GitHub. A command text that a shell runs (sh -c, eval, trap,
// script -c, su -c, watch, parallel, find -exec, an alias the command
// defines, a shell reading a here-string or echo output) is read as a
// command of its own. A text it cannot read becomes a step of kind
// "unread" when the command text holds a publish verb.
func ReadPublishCommand(cmd string) PublishCommand {
	r := &pubReader{full: cmd, aliases: map[string]string{}, gitAliases: map[string]string{}}
	return PublishCommand{Steps: pubKeepSources(r.read(cmd, 0, newPubVars()))}
}

// pubKeepSources drops the source steps (git merge, git apply, ...) and
// clears the SourceRevs of a step when no other step follows it: what they
// bring in is then not published by this command.
func pubKeepSources(steps []PublishStep) []PublishStep {
	var out []PublishStep
	stashed := false
	for i, st := range steps {
		switch {
		case st.stash == pubStashPush:
			stashed = true
			continue
		case st.stash == pubStashTop && stashed:
			// git stash && ... && git stash pop: the stash holds the
			// changes of the work tree, which the later steps read.
			continue
		}
		later := slices.ContainsFunc(steps[i+1:], func(s PublishStep) bool { return !s.source })
		if !later {
			st.SourceRevs = nil
			if st.source {
				continue
			}
		}
		out = append(out, st)
	}
	return out
}

// pubMaxDepth is the number of nested command texts read; deeper text is
// not read.
const pubMaxDepth = 8

// pubMaxReads is the number of command texts one ReadPublishCommand reads:
// an alias that runs itself several times would otherwise take time
// exponential in pubMaxDepth.
const pubMaxReads = 64

// read reads one command text. The directories of the steps it returns
// are relative to the directory the text starts in. depth counts the
// texts around it; vars are the variables of the shell that runs it.
func (r *pubReader) read(cmd string, depth int, vars *pubVars) []PublishStep {
	if depth > pubMaxDepth {
		return r.hidden("a command nested deeper than the scan reads")
	}
	if r.reads++; r.reads > pubMaxReads {
		return r.hidden("more nested commands than the scan reads")
	}
	var out []PublishStep
	outer, docs, ok := splitHereDocs(cmd)
	if !ok {
		outer, docs = cmd, nil
	}
	segs := publishSegments(tokenizeShellZsh(outer))
	stack := []pubFrame{{cur: pubDirs{lists: [][]string{nil}}}}
	loops := 0
	nextDoc := 0
	segDocs := make([][]hereDoc, len(segs))
	for i, seg := range segs {
		for _, t := range seg.toks {
			if t.kind == tokRedirRead && (t.value == "<<" || t.value == "<<-") {
				// When the bodies could not be split off, the whole text
				// stands for the body.
				d := hereDoc{body: cmd}
				if ok && nextDoc < len(docs) {
					d = docs[nextDoc]
					nextDoc++
				}
				segDocs[i] = append(segDocs[i], d)
			}
		}
	}
	creates := pubCreatesBefore(segs)
	for si, seg := range segs {
		for _, sep := range seg.pre {
			top := &stack[len(stack)-1]
			switch sep {
			case "&&":
			case "(":
				stack = append(stack, pubFrame{cur: top.cur})
			case ")":
				top.endList()
				if len(stack) > 1 {
					stack = stack[:len(stack)-1]
				}
			default:
				top.endList()
			}
		}
		fr := &stack[len(stack)-1]
		addSteps := func(steps []PublishStep, markCreated bool) {
			for _, step := range steps {
				if markCreated && step.Kind == "gh" && creates[si] {
					step.MaybeCreated = true
				}
				own := append([][]string{step.Dirs}, step.AltDirs...)
				var lists [][]string
				for _, l := range fr.cur.lists {
					for _, o := range own {
						lists = append(lists, append(slices.Clone(l), o...))
					}
				}
				if len(lists) > pubMaxDirLists {
					lists = lists[:1]
					step.DirUnknown = true
				}
				step.Dirs = lists[0]
				step.AltDirs = lists[1:]
				if len(step.AltDirs) == 0 {
					step.AltDirs = nil
				}
				step.DirUnknown = step.DirUnknown || fr.cur.unknown
				out = append(out, step)
			}
		}
		// Command substitutions inside words and expanding here-documents
		// execute in a subshell with the current directory and variables.
		for _, t := range seg.toks {
			if t.kind == tokWord && t.unresolved {
				for _, sub := range extractCommandSubsts(t.raw) {
					addSteps(r.read(sub, depth+1, vars.clone()), false)
				}
			}
		}
		for _, d := range segDocs[si] {
			if d.expands {
				for _, sub := range d.substs() {
					addSteps(r.read(sub, depth+1, vars.clone()), false)
				}
			}
		}
		words := commandWords(seg.toks)
		// A reserved word or "{" before the command: `then git push`,
		// `{ git add -A`, `! git push`, `function f { git push`.
		// negated: `! cd x && cmd` runs cmd when cd fails; `coproc cd x`
		// runs cd in the background.
		negated := false
		for len(words) > 0 && words[0].value == words[0].raw {
			w := words[0].value
			if w == "function" && len(words) > 1 {
				words = words[2:] // function NAME [()] { BODY
				continue
			}
			if !slices.Contains(publishReservedWords, w) {
				break
			}
			negated = negated || w == "!" || w == "coproc"
			if w == "do" {
				loops++
			}
			words = words[1:]
			if w == "coproc" && len(words) > 1 && words[1].value == "{" {
				words = words[1:] // coproc NAME { ...
			}
		}
		if len(words) > 0 && words[0].value == "done" && words[0].raw == "done" && loops > 0 {
			loops--
		}
		if len(words) > 1 && words[0].raw == "for" {
			vars.loop(words[1:])
			continue
		}
		lead := 0
		for lead < len(words) && isPublishAssignment(words[lead]) {
			lead++
		}
		if lead > 0 && lead == len(words) {
			vars.assign(words)
			continue
		}
		gitEnv := false
		for _, w := range words[:lead] {
			gitEnv = gitEnv || publishGitEnvChangesRepo(w.raw)
		}
		words = words[lead:]
		if len(words) == 0 {
			continue
		}
		if vars.builtin(words) {
			continue
		}
		alts := vars.resolve(words)
		for _, alt := range alts {
			inner, peeled, _ := pubPeel(alt)
			if len(inner) > 0 && !inner[0].unresolved && len(alts) == 1 {
				switch prog := filepath.Base(inner[0].value); prog {
				case "cd", "pushd":
					prev := fr.cur
					args := inner[1:]
					d, ok := publishCdTarget(args)
					if prog == "pushd" && len(args) == 0 {
						ok = false // pushd alone swaps the top two directories
					}
					if ok && loops > 0 && !strings.HasPrefix(d, "/") && !filepath.IsAbs(d) && !strings.HasPrefix(d, "~") {
						ok = false // a relative cd in a loop moves on each turn
					}
					if prog == "pushd" {
						fr.pushd = append(fr.pushd, prev)
					}
					if !ok {
						fr.cur.unknown = true
						continue
					}
					changed := prev.with(d)
					pipedIn := len(seg.pre) > 0 && strings.HasPrefix(seg.pre[len(seg.pre)-1], "|") && seg.pre[len(seg.pre)-1] != "||"
					if seg.next == "&&" && len(peeled) == 0 && !pipedIn && !negated {
						// When cd fails the rest of the && list is skipped and the
						// directory is the one before it.
						fr.cur = changed
						rs := prev
						if fr.restore != nil {
							rs = fr.restore.union(prev)
						}
						fr.restore = &rs
					} else {
						fr.cur = changed.union(prev)
					}
					continue
				case "popd":
					if len(fr.pushd) == 0 || len(inner) > 1 {
						fr.cur.unknown = true
						continue
					}
					fr.cur = fr.cur.union(fr.pushd[len(fr.pushd)-1])
					fr.pushd = fr.pushd[:len(fr.pushd)-1]
					continue
				}
			} else if len(inner) > 0 && !inner[0].unresolved {
				switch filepath.Base(inner[0].value) {
				case "cd", "pushd", "popd":
					fr.cur.unknown = true
					continue
				}
			}
			sc := pubSegCtx{segs: segs, docs: segDocs, si: si}
			addSteps(r.simple(alt, sc, vars, depth, gitEnv), true)
		}
	}
	return out
}

// publishStdin returns what segment si reads as standard input: a file
// redirected with <, a here-string, a here-document, or the output of the
// command before a pipe when that is cat with file operands, echo or
// printf, git diff or git log. ok is false when it is not known.
func publishStdin(segs []pubSeg, docs [][]hereDoc, si, depth int) (in pubInput, ok bool) {
	in, ok = publishStdinRead(segs, docs, si, depth)
	if ok || depth > 8 || si == 0 || len(segs[si].pre) == 0 || segs[si].pre[len(segs[si].pre)-1] != "|" {
		return in, ok
	}
	// git diff [--cached] | cmd
	for _, t := range segs[si].toks {
		if t.kind == tokRedirRead && (t.fd == "" || t.fd == "0") {
			return in, ok
		}
	}
	words := commandWords(segs[si-1].toks)
	if d, isDiff := pubGitDiff(words); isDiff {
		return pubInput{diffs: []PublishDiff{d}}, true
	}
	return in, ok
}

// pubInput is the content a step reads as standard input.
type pubInput struct {
	files []shellToken
	texts []PublishText
	diffs []PublishDiff
	logs  []PublishLog
	// substUnread names command substitutions in the input whose output
	// the scan does not know.
	substUnread []string
}

// addSubst adds the content of the command substitutions in a word of
// the input.
func (in *pubInput) addSubst(w shellToken) {
	if !w.unresolved {
		return
	}
	in.addSubsts(extractCommandSubsts(w.raw))
}

// addSubsts adds the content of command substitutions: those of a word, or
// of the body of an expanding here-document.
func (in *pubInput) addSubsts(subs []string) {
	for _, sub := range subs {
		out, known := pubSubstOutput(sub)
		if !known {
			in.substUnread = append(in.substUnread, "the output of a command substitution in standard input")
			continue
		}
		in.files = append(in.files, out.files...)
		in.diffs = append(in.diffs, out.diffs...)
		in.logs = append(in.logs, out.logs...)
	}
}

func publishStdinRead(segs []pubSeg, docs [][]hereDoc, si, depth int) (in pubInput, ok bool) {
	if depth > 8 {
		return in, false
	}
	seg := segs[si]
	found := false
	doc := 0
	for i, t := range seg.toks {
		if t.kind != tokRedirRead {
			continue
		}
		heredoc := t.value == "<<" || t.value == "<<-"
		if t.fd != "" && t.fd != "0" {
			if heredoc {
				doc++
			}
			continue
		}
		found = true
		in, ok = pubInput{}, false
		switch {
		case heredoc:
			if doc < len(docs[si]) {
				in.texts, ok = []PublishText{{Name: "standard input", Text: docs[si][doc].text()}}, true
				in.addSubsts(docs[si][doc].substs())
			}
			doc++
		case i+1 < len(seg.toks) && seg.toks[i+1].kind == tokWord:
			w := seg.toks[i+1]
			if t.value == "<<<" {
				in.texts, ok = []PublishText{{Name: "standard input", Text: pubWordText(w)}}, true
				in.addSubst(w)
			} else if t.value == "<" && !w.unresolved && w.value != "" {
				in.files, ok = []shellToken{w}, true
			}
		}
	}
	if found {
		return in, ok
	}
	if len(seg.pre) == 0 || si == 0 {
		return in, false
	}
	if p := seg.pre[len(seg.pre)-1]; p != "|" && p != "|&" {
		return in, false
	}
	words := commandWords(segs[si-1].toks)
	for len(words) > 0 && isPublishAssignment(words[0]) {
		words = words[1:]
	}
	if len(words) == 0 || words[0].unresolved {
		return in, false
	}
	switch filepath.Base(words[0].value) {
	case "cat":
		_, operands := parsePubArgs(words[1:], pubArgSpec{})
		if len(operands) == 0 {
			return publishStdinRead(segs, docs, si-1, depth+1)
		}
		for _, w := range operands {
			if w.unresolved || w.value == "-" {
				return pubInput{}, false
			}
			in.files = append(in.files, w)
		}
		return in, true
	case "echo", "printf":
		args := make([]string, 0, len(words))
		for _, w := range words[1:] {
			args = append(args, pubWordText(w))
			in.addSubst(w)
		}
		// echo joins its words with spaces; printf applies its format.
		// Both readings, and the words without a separator, are scanned.
		in.texts = append(in.texts, PublishText{Name: "standard input", Text: strings.Join(args, " ")})
		if filepath.Base(words[0].value) == "printf" {
			in.texts = append(in.texts, PublishText{Name: "standard input", Text: pubPrintf(args)})
			if len(args) > 1 {
				in.texts = append(in.texts, PublishText{Name: "standard input", Text: strings.Join(args[1:], "")})
			}
		}
		return in, true
	case "git":
		if l, isLog := pubGitLog(words); isLog {
			in.logs = append(in.logs, l)
			return in, true
		}
	}
	return in, false
}

// pubPrintf returns what printf FORMAT ARG... prints: each conversion
// (%s, %b, %d, ...) is replaced by the next argument as written, and the
// format is used again while arguments are left. printf -v prints nothing.
func pubPrintf(args []string) string {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 || args[0] == "-v" {
		return ""
	}
	format, rest := args[0], args[1:]
	var b strings.Builder
	for pass := 0; pass < 64 && b.Len() < 1<<20; pass++ {
		used := 0
		for i := 0; i < len(format); i++ {
			c := format[i]
			if c == '\\' && i+1 < len(format) {
				i++
				switch format[i] {
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				default:
					b.WriteByte(format[i])
				}
				continue
			}
			if c != '%' {
				b.WriteByte(c)
				continue
			}
			j := i + 1
			for j < len(format) && strings.IndexByte("-+ #0123456789.*", format[j]) >= 0 {
				j++
			}
			if j >= len(format) {
				b.WriteString(format[i:])
				break
			}
			i = j
			if format[j] == '%' {
				b.WriteByte('%')
				continue
			}
			if used < len(rest) {
				b.WriteString(rest[used])
			}
			used++
		}
		if used == 0 || used >= len(rest) {
			break
		}
		rest = rest[used:]
	}
	return b.String()
}

// pubWordText is the text of a word the command publishes: its value, or
// the word as written when it holds an expansion.
func pubWordText(w shellToken) string {
	if w.unresolved {
		return w.raw
	}
	return w.value
}

// publishReservedWords are the shell words that may stand before a command
// in its segment.
var publishReservedWords = []string{"{", "!", "if", "then", "else", "elif", "do", "while", "until", "coproc"}

// publishGitEnvSafe are the GIT_ variables that do not change which
// repository, work tree, index or files git reads.
var publishGitEnvSafe = []string{
	"GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_AUTHOR_DATE",
	"GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GIT_COMMITTER_DATE",
	"GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_PAGER", "GIT_SSH", "GIT_SSH_COMMAND",
	"GIT_SSH_VARIANT", "GIT_ASKPASS", "GIT_TERMINAL_PROMPT", "GIT_CURL_VERBOSE",
	"GIT_MERGE_AUTOEDIT", "GIT_OPTIONAL_LOCKS", "GIT_PROGRESS_DELAY", "GIT_FLUSH",
	"GIT_HTTP_USER_AGENT", "GIT_REFLOG_ACTION", "GIT_ADVICE", "GIT_LFS_SKIP_SMUDGE",
}

// publishGitEnvChangesRepo reports whether the assignment NAME=VALUE sets a
// GIT_ variable that may change what git reads: GIT_DIR, GIT_WORK_TREE,
// GIT_INDEX_FILE, a configuration variable, or one this reader does not
// know.
func publishGitEnvChangesRepo(assign string) bool {
	name, _, _ := strings.Cut(assign, "=")
	if !strings.HasPrefix(name, "GIT_") {
		return false
	}
	return !slices.Contains(publishGitEnvSafe, name) && !strings.HasPrefix(name, "GIT_TRACE")
}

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

// publishHomeRe matches a word that is $HOME or ${HOME}, quoted or not,
// with an optional literal rest that starts with "/".
var publishHomeRe = lazyRegexp(`^"?(\$HOME|\$\{HOME\})"?((/[^"'$\x60\\]*)?)"?$`)

// publishDirWord returns the directory a word names: a literal word, or
// $HOME with a literal rest, read as "~". ok is false for a variable, a
// substitution, ~user or a quoted ~.
func publishDirWord(d shellToken) (string, bool) {
	if d.unresolved {
		m := publishHomeRe.FindStringSubmatch(d.raw)
		if m == nil {
			return "", false
		}
		return "~" + m[2], true
	}
	if d.value == "" || publishQuotedTilde(d) {
		return "", false
	}
	if strings.HasPrefix(d.value, "~") && d.value != "~" && !strings.HasPrefix(d.value, "~/") {
		return "", false
	}
	return d.value, true
}

// publishCdTarget returns the directory of cd ARGS when it is one literal
// word (or $HOME): not "-", not a variable, not ~user. cd with no operand
// goes to the home directory.
func publishCdTarget(args []shellToken) (string, bool) {
	for len(args) > 0 && (args[0].value == "-P" || args[0].value == "-L") {
		args = args[1:]
	}
	if len(args) > 0 && args[0].value == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return "~", true
	}
	if len(args) != 1 || args[0].value == "-" {
		return "", false
	}
	return publishDirWord(args[0])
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
				_, raw, _ := strings.Cut(w.raw, "=")
				o.value, o.has = shellToken{kind: tokWord, value: value, raw: raw, unresolved: w.unresolved}, true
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
					o.value, o.has = shellToken{kind: tokWord, value: v[j+1:], raw: w.raw, unresolved: w.unresolved}, true
				} else if i+1 < len(args) {
					i++
					o.value, o.has = args[i], true
				}
				j = len(v)
			case strings.IndexByte(spec.shortAttached, c) >= 0:
				if j+1 < len(v) {
					o.value, o.has = shellToken{kind: tokWord, value: v[j+1:], raw: w.raw, unresolved: w.unresolved}, true
				}
				j = len(v)
			}
			opts = append(opts, o)
		}
	}
	return opts, operands
}

// pubGitValueOpts are the options of git itself, before the subcommand,
// that take the next word as their value (git 2.56 handle_options; and
// --super-prefix of older versions). --exec-path and --list-cmds take a
// value only after "=".
var pubGitValueOpts = []string{"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--attr-source", "--super-prefix"}

// pubGitFlags are the options of git itself that take no value.
var pubGitFlags = []string{
	"-p", "--paginate", "-P", "--no-pager", "--no-replace-objects", "--no-lazy-fetch",
	"--no-optional-locks", "--no-advice", "--bare", "--literal-pathspecs", "--glob-pathspecs",
	"--noglob-pathspecs", "--icase-pathspecs", "-v", "--version", "-h", "--help",
	"--exec-path", "--html-path", "--man-path", "--info-path",
}

// gitPublishSubcommands are the subcommands readGitPublish reads.
var gitPublishSubcommands = []string{"add", "stage", "commit", "push", "tag", "notes", "send-pack", "subtree", "send-email"}

// gitCommands are the commands of git (git --list-cmds=main,others of git
// 2.5x plus common add-ons). A subcommand not listed may be an alias.
var gitCommands = map[string]bool{}

func init() {
	for _, c := range strings.Fields(`add am annotate apply archimport archive backfill bisect blame branch bugreport
		bundle cat-file check-attr check-ignore check-mailmap check-ref-format checkout checkout-index cherry
		cherry-pick citool clean clone column commit commit-graph commit-tree config count-objects credential
		credential-cache credential-store cvsexportcommit cvsimport cvsserver daemon describe diagnose diff
		diff-files diff-index diff-pairs diff-tree difftool fast-export fast-import fetch fetch-pack
		filter-branch fmt-merge-msg for-each-ref for-each-repo format-patch format-rev fsck fsck-objects gc
		get-tar-commit-id grep gui hash-object help history hook http-backend http-fetch http-push imap-send
		index-pack init init-db instaweb interpret-trailers last-modified log ls-files ls-remote ls-tree
		mailinfo mailsplit maintenance merge merge-base merge-file merge-index merge-octopus merge-one-file
		merge-ours merge-recursive merge-resolve merge-subtree merge-tree mergetool mktag mktree
		multi-pack-index mv name-rev notes p4 pack-objects pack-redundant pack-refs patch-id pickaxe prune
		prune-packed pull push quiltimport range-diff read-tree rebase receive-pack reflog refs remote
		remote-ext remote-fd remote-ftp remote-ftps remote-http remote-https repack replace replay repo
		request-pull rerere reset restore rev-list rev-parse revert rm send-email send-pack sh-i18n
		sh-setup shell shortlog show show-branch show-index show-ref sparse-checkout stage stash status
		stripspace submodule subtree svn switch symbolic-ref tag unpack-file unpack-objects update-index
		update-ref update-server-info upload-archive upload-pack url-parse var verify-commit verify-pack
		verify-tag version whatchanged worktree write-tree lfs annex flow crypt secret secrets filter-repo
		absorb branchless machete town spice stack revise imerge extras sizer`) {
		gitCommands[c] = true
	}
}

// readGitPublish reads git [global options] add|stage|commit|push|tag|notes
// |send-pack|subtree push. An option git does not list is read as taking
// the next word as its value unless that word is one of these subcommands,
// so an option added in a later git version cannot hide the subcommand.
//
// aliases are the git aliases the command defined before; git -c
// alias.NAME=VALUE adds one. When the subcommand is an alias, text is the
// command the alias runs. A subcommand git does not have gives a step of
// kind "git-alias", and one built from a variable a step of kind "unread".
func readGitPublish(words []shellToken, aliases map[string]string) (step PublishStep, ok bool, text string) {
	worktreeConfig := func(v string) bool {
		return strings.HasPrefix(strings.ToLower(v), "core.worktree")
	}
	var prefix []string
	remoteSet := false
	var pushSet pubPushSettings
	i := 1
	for i < len(words) && strings.HasPrefix(words[i].value, "-") {
		if v := words[i].value; i+1 < len(words) && (v == "-c" || v == "--config-env") {
			remoteSet = remoteSet || pubRemoteConfig(words[i+1])
			pushSet.add(words[i+1], v == "--config-env")
		} else if c, ok := strings.CutPrefix(v, "--config-env="); ok {
			remoteSet = remoteSet || pubRemoteConfig(shellToken{value: c})
			pushSet.add(shellToken{value: c}, true)
		}
		if words[i].value == "-c" && i+1 < len(words) {
			if k, v, ok := strings.Cut(words[i+1].value, "="); ok && len(k) > 6 && strings.EqualFold(k[:6], "alias.") {
				aliases = maps.Clone(aliases)
				if aliases == nil {
					aliases = map[string]string{}
				}
				aliases[k[6:]] = v
				if words[i+1].unresolved {
					aliases[k[6:]] = pubAliasUnknown
				}
			}
		}
		next := gitOptEnd(words, i, &step, worktreeConfig)
		if next < 0 {
			return step, false, ""
		}
		next = min(next, len(words))
		if words[i].value != "-C" {
			for _, w := range words[i:next] {
				prefix = append(prefix, w.raw)
			}
		}
		i = next
	}
	step, ok, text = readGitSub(words, i, step, aliases, strings.Join(prefix, " "))
	if remoteSet && step.Kind == "git-push" {
		// The remote's URL or the push target is set on the command line:
		// what its remote-tracking refs hold says nothing of the target.
		step.RemoteUnknown = true
	}
	if step.Kind == "git-push" {
		pushSet.apply(&step)
	}
	return step, ok, text
}

// pubPushSettings are the git -c settings of a command that change what
// git push sends.
type pubPushSettings struct {
	// refs: remote.NAME.push, which may make a push with no refspec send
	// any branch or tag; or a setting built from a variable, which may be
	// that.
	refs bool
	// matching: push.default=matching, which makes a push with no refspec
	// send every branch.
	matching bool
	// followTags: push.followTags set true, or a setting built from a
	// variable.
	followTags bool
}

// add reads the setting word w of git -c NAME=VALUE, or of git
// --config-env NAME=ENVVAR when env is true: the value then comes from the
// environment and is not known.
func (p *pubPushSettings) add(w shellToken, env bool) {
	if w.unresolved {
		p.refs, p.followTags = true, true
		return
	}
	k, v, hasValue := strings.Cut(w.value, "=")
	k = strings.ToLower(k)
	v = strings.TrimSpace(v)
	switch {
	case strings.HasPrefix(k, "remote.") && strings.HasSuffix(k, ".push"):
		p.refs = true
	case k == "push.default":
		// Another value sends no more than a push without the setting.
		// A value git rejects makes the push fail.
		if env || strings.EqualFold(v, "matching") {
			p.matching = true
		}
	case k == "push.followtags":
		if b, ok := gitConfigBool(v, hasValue); env || !ok || b {
			p.followTags = true
		}
	}
}

// gitConfigBool reads a git boolean setting value as git does: a NAME with
// no =VALUE is true, an empty value false. ok is false for a value git
// does not read as a boolean.
func gitConfigBool(v string, hasValue bool) (b, ok bool) {
	if !hasValue {
		return true, true
	}
	switch strings.ToLower(v) {
	case "true", "yes", "on":
		return true, true
	case "", "false", "no", "off":
		return false, true
	}
	if n, err := strconv.Atoi(v); err == nil {
		return n != 0, true
	}
	return false, false
}

// apply widens what the git push step sends by the settings, when the
// command names no refspec (git uses the settings only then): every branch
// and tag for refs, every branch for matching. followTags adds the
// annotated tags that point into what the push sends.
func (p pubPushSettings) apply(step *PublishStep) {
	if (p.refs || p.matching) && len(step.Revs) == 0 && len(step.RevOptions) == 0 {
		step.RevOptions = appendUnique(step.RevOptions, "--branches")
		if p.refs {
			step.RevOptions = appendUnique(step.RevOptions, "--tags")
		}
	}
	step.FollowTags = step.FollowTags || p.followTags
}

// pubRemoteConfig reports whether the git -c NAME=VALUE word sets where
// git push sends: remote.*, url.*.insteadOf, branch.*.remote or
// pushRemote. A word built from a variable may set any.
func pubRemoteConfig(w shellToken) bool {
	if w.unresolved {
		return true
	}
	k, _, _ := strings.Cut(strings.ToLower(w.value), "=")
	return strings.HasPrefix(k, "remote.") || strings.HasPrefix(k, "url.") ||
		strings.HasPrefix(k, "branch.") && (strings.HasSuffix(k, ".remote") || strings.HasSuffix(k, ".pushremote"))
}

// gitOptEnd reads the git option at words[i] into step and returns the
// index after it; -1 when the words end in an option that needs a value.
func gitOptEnd(words []shellToken, i int, step *PublishStep, worktreeConfig func(string) bool) int {
	if i >= len(words) {
		return i
	}
	w := words[i]
	v := w.value
	if !strings.HasPrefix(v, "-") {
		return i
	}
	name, value, eq := strings.Cut(v, "=")
	switch {
	case eq && strings.HasPrefix(v, "--"):
		switch name {
		case "--git-dir", "--work-tree":
			step.DirUnknown = true
		case "--config-env":
			step.DirUnknown = step.DirUnknown || worktreeConfig(value)
		}
		return i + 1
	case v == "-C":
		if i+1 >= len(words) {
			return -1
		}
		if d, ok := publishDirWord(words[i+1]); ok {
			step.Dirs = append(step.Dirs, d)
		} else if words[i+1].unresolved || words[i+1].value != "" {
			step.DirUnknown = true
		}
		return i + 2
	case slices.Contains(pubGitValueOpts, v):
		if i+1 < len(words) {
			val := words[i+1]
			switch {
			case v == "--git-dir" || v == "--work-tree":
				step.DirUnknown = true
			case v == "-c" || v == "--config-env":
				step.DirUnknown = step.DirUnknown || val.unresolved || worktreeConfig(val.value)
			}
		}
		return i + 2
	case slices.Contains(pubGitFlags, v):
		return i + 1
	default:
		// An option this reader does not know.
		if i+1 < len(words) && !slices.Contains(gitPublishSubcommands, words[i+1].value) {
			return i + 2
		}
		return i + 1
	}
}

// readGitSub reads the git subcommand at words[i].
func readGitSub(words []shellToken, i int, step PublishStep, aliases map[string]string, prefix string) (PublishStep, bool, string) {
	if i >= len(words) {
		return step, false, ""
	}
	if words[i].unresolved {
		return PublishStep{Kind: "unread", Unread: []string{"a git subcommand built from a variable or a substitution"}}, true, ""
	}
	args := words[i+1:]
	sub := words[i].value
	if a, ok := aliases[sub]; ok && !gitCommands[sub] {
		switch {
		case a == pubAliasUnknown:
			return PublishStep{Kind: "unread", Unread: []string{"a git alias whose value the scan cannot read"}}, true, ""
		case strings.HasPrefix(a, "!"):
			cd := ""
			for _, d := range step.Dirs {
				cd += "cd " + pubQuoteDir(d) + " && "
			}
			return step, false, cd + a[1:] + " " + pubRawJoin(args)
		}
		cd := ""
		for _, d := range step.Dirs {
			cd += " -C " + pubQuoteDir(d)
		}
		return step, false, "git" + cd + " " + prefix + " " + a + " " + pubRawJoin(args)
	}
	if !gitCommands[sub] && !strings.HasPrefix(sub, "-") && sub != "" {
		step.Kind = "git-alias"
		step.Alias, step.GitPrefix, step.AliasArgs = sub, prefix, pubRawJoin(args)
		return step, true, ""
	}
	step, ok := readGitSubcommand(sub, args, step)
	return step, ok, ""
}

// pubQuoteDir quotes a directory of Dirs for the shell; a leading "~"
// stays unquoted so the reader takes it as the home directory again.
func pubQuoteDir(d string) string {
	if d == "~" {
		return d
	}
	if rest, ok := strings.CutPrefix(d, "~/"); ok {
		return "~/" + shellQuoteWord(rest)
	}
	return shellQuoteWord(d)
}

// readGitSubcommand reads git SUB ARGS.
func readGitSubcommand(sub string, args []shellToken, step PublishStep) (PublishStep, bool) {
	switch sub {
	case "send-pack":
		return readGitSendPack(args, step)
	case "subtree":
		return readGitSubtreePush(args, step)
	case "send-email":
		return readGitSendEmail(args, step)
	}
	return readGitBasic(sub, args, step)
}

// readGitSendPack reads git send-pack [OPTIONS] REMOTE [REF...]: it sends
// the refs, or all branches with --all or no ref, to REMOTE.
func readGitSendPack(args []shellToken, step PublishStep) (PublishStep, bool) {
	step.Kind = "git-push"
	opts, operands := parsePubArgs(args, pubArgSpec{long: []string{"receive-pack", "exec", "push-option", "upload-pack"}})
	for _, o := range opts {
		switch o.name {
		case "--all":
			step.RevOptions = appendUnique(step.RevOptions, "--branches")
		case "--mirror":
			step.RevOptions = appendUnique(step.RevOptions, "--all")
		case "--stdin":
			step.RevOptions = appendUnique(step.RevOptions, "--branches")
			step.RevOptions = appendUnique(step.RevOptions, "--tags")
		}
	}
	if len(operands) == 0 {
		return step, false
	}
	step.Remote = operands[0].value
	step.RemoteUnknown = true // a URL or a path: what it holds is not known
	if len(operands) == 1 {
		step.RevOptions = appendUnique(step.RevOptions, "--branches")
	}
	pubPushRefs(&step, operands[1:])
	return step, true
}

// readGitSubtreePush reads git subtree push --prefix=P REMOTE REF: it
// pushes commits split from the history of HEAD.
func readGitSubtreePush(args []shellToken, step PublishStep) (PublishStep, bool) {
	_, operands := parsePubArgs(args, pubArgSpec{short: "Pmb", long: []string{"prefix", "message", "branch", "onto", "annotate"}})
	if len(operands) == 0 || operands[0].value != "push" || operands[0].unresolved {
		return step, false
	}
	step.Kind = "git-push"
	if len(operands) > 1 {
		r := operands[1]
		step.Remote = r.value
		step.RemoteUnknown = r.unresolved || r.value == "" || strings.ContainsAny(r.value, "/:\\") || r.value == "."
	}
	// push REMOTE [+][LOCAL-COMMIT:]REMOTE-REF splits LOCAL-COMMIT (HEAD
	// when not written).
	if len(operands) > 2 {
		if r := operands[2]; r.unresolved {
			pubPushRefs(&step, operands[2:3])
		} else if src, _, ok := strings.Cut(strings.TrimPrefix(r.value, "+"), ":"); ok && src != "" {
			step.Revs = append(step.Revs, src)
		}
	}
	return step, true
}

// readGitSendEmail reads git send-email [OPTIONS] FILE|DIRECTORY|REVISION...:
// it mails the patch files, or the patches git format-patch makes of the
// revisions. Paths holds the operands; an option git send-email does not
// have is a git format-patch option that selects commits (-1, --root),
// which Unread names.
func readGitSendEmail(args []shellToken, step PublishStep) (PublishStep, bool) {
	step.Kind = "git-send-email"
	opts, operands := parsePubArgs(args, pubArgSpec{long: pubSendEmailValueOpts})
	for _, o := range opts {
		name := strings.TrimPrefix(o.name, "--")
		if strings.HasPrefix(o.name, "--") && (slices.Contains(pubSendEmailValueOpts, name) || slices.Contains(pubSendEmailFlags, strings.TrimPrefix(name, "no-"))) {
			continue
		}
		step.Unread = append(step.Unread, "the commits git send-email selects with "+o.name)
	}
	for _, w := range operands {
		if w.unresolved {
			step.Unread = append(step.Unread, "a git send-email operand built from a variable")
			continue
		}
		if w.value != "" {
			step.Paths = append(step.Paths, w.value)
		}
	}
	return step, true
}

// pubSendEmailValueOpts are the options of git send-email that take a value.
var pubSendEmailValueOpts = []string{"to", "cc", "bcc", "from", "subject", "in-reply-to", "reply-to", "smtp-server",
	"smtp-server-port", "smtp-server-option", "smtp-user", "smtp-pass", "smtp-encryption", "smtp-domain", "smtp-auth",
	"smtp-ssl-cert-path", "identity", "to-cmd", "cc-cmd", "header-cmd", "compose-encoding", "transfer-encoding",
	"8bit-encoding", "confirm", "suppress-cc", "batch-size", "relogin-delay", "sendmail-cmd", "envelope-sender"}

// pubSendEmailFlags are the options of git send-email that take no value
// (each also as --no-NAME, which some value options have too).
var pubSendEmailFlags = []string{"compose", "dry-run", "quiet", "force", "suppress-from", "smtp-ssl", "smtp-debug",
	"signed-off-by-cc", "cc-cover", "to-cover", "chain-reply-to", "thread", "validate", "annotate", "format-patch",
	"xmailer", "to", "cc", "bcc", "identity", "header-cmd", "smtp-auth", "batch-size", "relogin-delay", "dump-aliases"}

// pubPushRefs adds the refspecs of git push to step.
func pubPushRefs(step *PublishStep, refs []shellToken) {
	for k := 0; k < len(refs); k++ {
		r := refs[k]
		// "tag NAME" is git's short form of refs/tags/NAME:refs/tags/NAME.
		if r.value == "tag" && !r.unresolved && k+1 < len(refs) {
			k++
			if refs[k].unresolved {
				step.RevOptions = appendUnique(step.RevOptions, "--tags")
			} else if refs[k].value != "" {
				step.Revs = append(step.Revs, "refs/tags/"+refs[k].value)
			}
			continue
		}
		src, _, _ := strings.Cut(strings.TrimPrefix(r.value, "+"), ":")
		switch {
		case r.unresolved:
			// Any local branch or tag: they are all scanned.
			step.RevOptions = appendUnique(step.RevOptions, "--branches")
			step.RevOptions = appendUnique(step.RevOptions, "--tags")
		case src == "" || strings.HasPrefix(src, "-"):
		case strings.Contains(src, "*"):
			// A pattern (refs/heads/*:refs/heads/*) sends every ref it
			// matches.
			switch {
			case strings.HasPrefix(src, "refs/heads/"):
				step.RevOptions = appendUnique(step.RevOptions, "--branches")
			case strings.HasPrefix(src, "refs/tags/"):
				step.RevOptions = appendUnique(step.RevOptions, "--tags")
			default:
				step.RevOptions = appendUnique(step.RevOptions, "--all")
			}
		default:
			step.Revs = append(step.Revs, src)
		}
	}
}

// readGitBasic reads git add|stage|commit|push|tag|notes ARGS.
func readGitBasic(sub string, args []shellToken, step PublishStep) (PublishStep, bool) {
	switch sub {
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
				step.PathsUnknown = true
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
		message, amend := false, false
		for _, o := range opts {
			switch o.name {
			case "-a", "--all":
				step.All = true
			case "-m", "--message", "--trailer":
				message = message || o.name != "--trailer"
				addPubText(&step, o)
			case "-F", "--file":
				message = true
				if o.has {
					addPubFile(&step, o.value)
				}
			case "-C", "-c", "--reuse-message", "--reedit-message", "--fixup", "--squash":
				// The message of another commit: -C REV, --fixup=amend:REV.
				message = true
				if !o.has {
					continue
				}
				rev := o.value
				if o.name == "--fixup" {
					if _, r, ok := strings.Cut(rev.value, ":"); ok {
						rev.value = r
					}
				}
				addPubLogRev(&step, rev)
			case "--amend":
				amend = true
			case "--pathspec-from-file":
				step.Unread = append(step.Unread, "pathspecs from a file")
			}
		}
		if amend && !message {
			// git commit --amend keeps the message of HEAD.
			step.Logs = append(step.Logs, PublishLog{Revs: []string{"HEAD"}, Max: 1, NoWalk: true})
		}
		addPubPaths(&step, operands)
	case "tag":
		step.Kind = "git-tag"
		opts, _ := parsePubArgs(args, pubArgSpec{
			short: "mFu",
			long: []string{"message", "file", "local-user", "cleanup", "trailer", "sort", "format",
				"contains", "no-contains", "merged", "no-merged", "points-at", "color", "column"},
		})
		for _, o := range opts {
			switch o.name {
			case "-d", "--delete", "-l", "--list", "-v", "--verify":
				return step, false
			case "-m", "--message", "--trailer":
				addPubText(&step, o)
			case "-F", "--file":
				if o.has {
					addPubFile(&step, o.value)
				}
			}
		}
	case "notes":
		step.Kind = "git-tag"
		rest := args
		for len(rest) > 0 && strings.HasPrefix(rest[0].value, "--ref") {
			if rest[0].value == "--ref" {
				rest = rest[min(2, len(rest)):]
			} else {
				rest = rest[1:]
			}
		}
		if len(rest) == 0 || (rest[0].value != "add" && rest[0].value != "append") {
			return step, false
		}
		opts, _ := parsePubArgs(rest[1:], pubArgSpec{short: "mFCc", long: []string{"message", "file", "reuse-message", "reedit-message"}})
		for _, o := range opts {
			switch o.name {
			case "-m", "--message":
				addPubText(&step, o)
			case "-F", "--file":
				if o.has {
					addPubFile(&step, o.value)
				}
			}
		}
	case "push":
		step.Kind = "git-push"
		opts, operands := parsePubArgs(args, pubArgSpec{
			short: "o", long: []string{"repo", "push-option", "receive-pack", "exec", "recurse-submodules"},
		})
		var repo *shellToken
		for _, o := range opts {
			switch o.name {
			case "--all", "--branches":
				step.RevOptions = appendUnique(step.RevOptions, "--branches")
			case "--tags":
				step.RevOptions = appendUnique(step.RevOptions, "--tags")
			case "--mirror":
				step.RevOptions = appendUnique(step.RevOptions, "--all")
			case "--follow-tags":
				step.FollowTags = true
			case "--repo":
				if o.has {
					v := o.value
					repo = &v
				}
			case "--recurse-submodules":
				if v := o.value.value; o.value.unresolved || (v != "check" && v != "no") {
					step.Unread = append(step.Unread, "the submodule commits of git push --recurse-submodules")
				}
			}
		}
		if len(operands) > 0 {
			repo = &operands[0]
		}
		if repo != nil {
			r := *repo
			step.Remote = r.value
			step.RemoteUnknown = r.unresolved || r.value == "" || strings.ContainsAny(r.value, "/:\\") || r.value == "."
		}
		if len(operands) > 1 {
			pubPushRefs(&step, operands[1:])
		}
	default:
		return readGitSource(sub, args, step)
	}
	if sub == "tag" {
		// git tag NAME COMMIT: a later git push of NAME sends COMMIT,
		// which NAME does not name yet when the scan runs.
		if src, ok := readGitSource(sub, args, PublishStep{}); ok {
			step.SourceRevs = src.SourceRevs
		}
	}
	if step.Kind == "git-tag" && len(step.Files) == 0 && len(step.Texts) == 0 && len(step.Unread) == 0 && !step.stdin {
		if len(step.SourceRevs) > 0 {
			step.Kind, step.source = "git-revs", true
			return step, true
		}
		return step, false // a tag or note without a message given in the command
	}
	return step, true
}

// pubGitRevSpecs are the git subcommands that move a branch, HEAD or the
// index to commits a revision names, with the options of each that take a
// value. A later git commit or git push of the same command publishes
// those commits, which the scan of that step, run before the command,
// does not see: git merge feat && git push.
var pubGitRevSpecs = map[string]pubArgSpec{
	"merge":       {short: "msXF", long: []string{"message", "strategy", "strategy-option", "file", "into-name", "cleanup"}},
	"rebase":      {short: "sXxC", long: []string{"onto", "strategy", "strategy-option", "exec", "whitespace"}},
	"cherry-pick": {short: "mX", long: []string{"mainline", "strategy", "strategy-option", "cleanup"}},
	"reset":       {long: []string{"pathspec-from-file"}},
	"checkout":    {short: "bB", long: []string{"orphan", "conflict", "pathspec-from-file"}},
	"switch":      {short: "cC", long: []string{"create", "force-create", "orphan", "conflict"}},
	"restore":     {short: "s", long: []string{"source", "conflict", "pathspec-from-file"}},
	"read-tree":   {long: []string{"index-output", "prefix"}},
	"branch":      {short: "tu", long: []string{"track", "set-upstream-to"}},
	"tag":         {short: "mFu", long: []string{"message", "file", "local-user", "cleanup", "trailer"}},
	"update-ref":  {short: "m"},
	"worktree":    {short: "bB", long: []string{"reason", "orphan"}},
	"stash":       {short: "m", long: []string{"message", "pathspec-from-file"}},
	"pull":        {short: "sXo", long: []string{"strategy", "strategy-option", "depth", "deepen", "shallow-since", "shallow-exclude", "upload-pack", "server-option", "negotiation-tip", "recurse-submodules"}},
	"fetch":       {short: "o", long: []string{"depth", "deepen", "shallow-since", "shallow-exclude", "upload-pack", "server-option", "negotiation-tip", "refmap", "recurse-submodules"}},
}

// readGitSource reads a git subcommand that brings content into the
// index, HEAD or a branch without publishing it: the steps after it in the
// same command may. It returns a step of kind "git-revs" (SourceRevs are
// the revisions it names), "git-patch" (git apply or git am: Files are the
// patches) or "git-add" (git update-index stages its paths like git add
// -f). A step only marked source is dropped by ReadPublishCommand when no
// other step follows it.
func readGitSource(sub string, args []shellToken, step PublishStep) (PublishStep, bool) {
	switch sub {
	case "update-index":
		return readGitUpdateIndex(args, step)
	case "apply", "am":
		return readGitPatch(sub, args, step)
	}
	spec, ok := pubGitRevSpecs[sub]
	if !ok {
		return step, false
	}
	opts, operands := parsePubArgs(args, spec)
	var revs []shellToken
	for _, o := range opts {
		switch {
		case !o.has:
			if sub == "branch" || sub == "tag" {
				switch o.name {
				case "-d", "-D", "--delete", "-l", "--list", "-v", "-vv", "--verify", "--show-current",
					"--contains", "--no-contains", "--merged", "--no-merged", "--points-at", "--unset-upstream", "--edit-description":
					return step, false
				}
			}
		case o.name == "--onto" || (sub == "restore" && (o.name == "-s" || o.name == "--source")):
			revs = append(revs, o.value)
		}
	}
	switch sub {
	case "stash":
		if len(operands) == 0 || operands[0].value == "push" || operands[0].value == "save" {
			// git stash: a later git stash pop of the command applies
			// this stash, the changes of the work tree, not an older one.
			step.Kind, step.source, step.stash = "git-revs", true, pubStashPush
			return step, true
		}
		switch operands[0].value {
		case "apply", "pop":
			operands = operands[1:]
		case "branch":
			operands = operands[min(2, len(operands)):]
		default:
			return step, false
		}
		if len(operands) == 0 {
			step.stash = pubStashTop
			operands = []shellToken{{kind: tokWord, value: "refs/stash", raw: "refs/stash"}}
		}
	case "worktree":
		if len(operands) == 0 || operands[0].value != "add" {
			return step, false
		}
		operands = operands[1:]
	case "pull", "fetch":
		// Only a pull or fetch from the repository itself moves a branch
		// to local commits; what a remote sends is on that remote.
		if len(operands) < 2 || operands[0].value != "." || operands[0].unresolved {
			return step, false
		}
		operands = operands[1:]
	}
	revs = append(revs, operands...)
	for _, w := range revs {
		if w.unresolved {
			// Any branch or tag, as for a push refspec built from a
			// variable.
			step.SourceRevs = appendUnique(step.SourceRevs, "--branches")
			step.SourceRevs = appendUnique(step.SourceRevs, "--tags")
			continue
		}
		// A refspec (+SRC:DST) and a range (A..B) name commits on each side.
		v := strings.TrimPrefix(w.value, "+")
		v, _, _ = strings.Cut(v, ":")
		if strings.HasPrefix(v, ".") {
			continue // a path: no ref name starts with "."
		}
		for _, r := range strings.Split(strings.ReplaceAll(v, "...", ".."), "..") {
			if r == "" || strings.HasPrefix(r, "-") || pubHeadRev(r) {
				continue
			}
			step.SourceRevs = appendUnique(step.SourceRevs, r)
		}
	}
	if len(step.SourceRevs) == 0 {
		return step, false
	}
	step.Kind, step.source = "git-revs", true
	return step, true
}

// pubHeadRev reports whether rev names HEAD or one of its ancestors: their
// commits are in HEAD already, which a later git push scans itself.
func pubHeadRev(rev string) bool {
	for _, h := range []string{"HEAD", "@"} {
		if rest, ok := strings.CutPrefix(rev, h); ok && (rest == "" || rest[0] == '~' || rest[0] == '^') {
			return true
		}
	}
	return false
}

// readGitUpdateIndex reads git update-index: it stages the content of the
// files it names, ignored ones too, like git add -f. Options that change
// only the flags of an entry stage nothing.
func readGitUpdateIndex(args []shellToken, step PublishStep) (PublishStep, bool) {
	step.Kind, step.Force = "git-add", true
	content := false
	flagsOnly := false
	var paths []shellToken
	for i := 0; i < len(args); i++ {
		w := args[i]
		v := w.value
		if v == "--" {
			paths = append(paths, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(v, "-") || w.unresolved {
			paths = append(paths, w)
			continue
		}
		name, _, _ := strings.Cut(v, "=")
		switch name {
		case "--add", "--remove", "--replace", "--info-only":
			content = true
		case "-g", "--again":
			content = true
			step.Update = true
		case "--stdin", "--index-info":
			content = true
			step.PathsUnknown = true
		case "--cacheinfo":
			content = true
			step.Unread = append(step.Unread, "the object git update-index --cacheinfo stages")
			if !strings.Contains(v, "=") && i+1 < len(args) {
				// --cacheinfo MODE,OBJECT,PATH or MODE OBJECT PATH.
				if strings.Count(args[i+1].value, ",") == 2 {
					i++
				} else {
					i = min(i+3, len(args)-1)
				}
			}
		case "--chmod", "--assume-unchanged", "--no-assume-unchanged", "--skip-worktree", "--no-skip-worktree",
			"--refresh", "--really-refresh", "--force-remove", "--unresolve", "--fsmonitor-valid", "--no-fsmonitor-valid",
			"--split-index", "--no-split-index", "--untracked-cache", "--no-untracked-cache", "--test-untracked-cache",
			"--force-untracked-cache", "--fsmonitor", "--no-fsmonitor", "--index-version", "--show-index-version":
			flagsOnly = true
			if name == "--index-version" && !strings.Contains(v, "=") {
				i++
			}
		}
	}
	if flagsOnly && !content {
		return step, false
	}
	addPubPaths(&step, paths)
	if len(step.Paths) == 0 && !step.PathsUnknown && !step.Update && len(step.Unread) == 0 {
		return step, false
	}
	return step, true
}

// readGitPatch reads git apply and git am: the patches they apply are
// published by git am, which commits them, and by git apply --cached or
// --index, which stage them. A plain git apply changes the work tree,
// which a later git add or git commit -a of the command publishes.
func readGitPatch(sub string, args []shellToken, step PublishStep) (PublishStep, bool) {
	step.Kind = "git-patch"
	spec := pubArgSpec{short: "pCp", long: []string{"exclude", "include", "directory", "whitespace", "build-fake-ancestor", "patch-format", "resolvemsg", "quoted-cr", "empty"}}
	if sub == "apply" {
		spec = pubArgSpec{short: "C", shortAttached: "p", long: []string{"exclude", "include", "directory", "whitespace", "build-fake-ancestor"}}
	}
	opts, operands := parsePubArgs(args, spec)
	staged, check := sub == "am", false
	for _, o := range opts {
		switch o.name {
		case "--cached", "--index", "-3", "--3way":
			staged = true
		case "--check", "--stat", "--numstat", "--summary":
			check = true
		case "--apply":
			check = false
		case "--continue", "--skip", "--abort", "--quit", "--show-current-patch", "--resolved", "-r", "--retry", "--allow-empty":
			return step, false
		}
	}
	if check {
		return step, false
	}
	step.source = !staged
	if len(operands) == 0 {
		step.stdin = true
	}
	for _, w := range expandBraceWords(operands) {
		if !w.unresolved && hasUnquotedGlob(w.raw) && strings.ContainsAny(w.value, "*?[") {
			step.Globs = append(step.Globs, w.value)
			continue
		}
		addPubFile(&step, w)
	}
	return step, true
}

func appendUnique(list []string, s string) []string {
	if slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}

// addPubPaths adds pathspec operands to step.
func addPubPaths(step *PublishStep, operands []shellToken) {
	for _, w := range expandBraceWords(operands) {
		// $PWD and ~+ are the directory of the shell, not that of git -C.
		shellDir := len(step.Dirs) > 0 && (strings.Contains(w.raw, "PWD") || strings.HasPrefix(w.raw, "~+"))
		if w.unresolved || shellDir {
			if step.Kind == "git-add" {
				step.PathsUnknown = true
				continue
			}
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
		step.stdin = true
	case w.value != "":
		step.Files = append(step.Files, w.value)
	}
}

// addPubLogRev adds the message of the commit rev names to step.
func addPubLogRev(step *PublishStep, rev shellToken) {
	switch {
	case rev.unresolved:
		step.Unread = append(step.Unread, "the message of a commit named by a variable")
	case rev.value != "":
		step.Logs = append(step.Logs, PublishLog{Revs: []string{rev.value}, Max: 1, NoWalk: true})
	}
}

// addPubText adds the value of option o as text step publishes.
func addPubText(step *PublishStep, o pubOpt) {
	if !o.has {
		return
	}
	if t := pubWordText(o.value); t != "" {
		step.Texts = append(step.Texts, PublishText{Name: o.name, Text: t})
	}
	if o.value.unresolved {
		pubSubstContent(step, o.value.raw)
	}
}

// ghVerb says how one gh command publishes: which options take a value,
// which of them are text GitHub shows and which name a file whose content
// it shows, and from which operand on the operands are uploaded files (0:
// none).
type ghVerb struct {
	spec      pubArgSpec
	texts     []string
	files     []string
	operands  int
	stdinBare bool // no file operand: the content is read from standard input
}

var (
	ghIssueCreate = ghVerb{
		spec: pubArgSpec{short: "abFlmptTR", long: []string{"assignee", "attach", "blocked-by", "blocking", "body",
			"body-file", "label", "milestone", "parent", "project", "recover", "template", "title", "type", "repo"}},
		texts: []string{"-b", "--body", "-t", "--title"},
		files: []string{"-F", "--body-file", "--attach", "--recover"},
	}
	ghIssueEdit = ghVerb{
		spec: pubArgSpec{short: "bFmtR", long: []string{"add-assignee", "add-blocked-by", "add-blocking", "add-label",
			"add-project", "add-sub-issue", "attach", "body", "body-file", "milestone", "parent", "remove-assignee",
			"remove-blocked-by", "remove-blocking", "remove-label", "remove-project", "remove-sub-issue", "title", "type", "repo"}},
		texts: []string{"-b", "--body", "-t", "--title"},
		files: []string{"-F", "--body-file", "--attach"},
	}
	ghComment = ghVerb{
		spec:  pubArgSpec{short: "bFR", long: []string{"attach", "body", "body-file", "repo"}},
		texts: []string{"-b", "--body"},
		files: []string{"-F", "--body-file", "--attach"},
	}
	ghPrCreate = ghVerb{
		spec: pubArgSpec{short: "aBbFHlmprTtR", long: []string{"assignee", "attach", "base", "body", "body-file", "head",
			"label", "milestone", "project", "recover", "reviewer", "template", "title", "repo"}},
		texts: []string{"-b", "--body", "-t", "--title"},
		files: []string{"-F", "--body-file", "--attach", "-T", "--template", "--recover"},
	}
	ghPrEdit = ghVerb{
		spec: pubArgSpec{short: "BbFmtR", long: []string{"add-assignee", "add-label", "add-project", "add-reviewer",
			"attach", "base", "body", "body-file", "milestone", "remove-assignee", "remove-label", "remove-project",
			"remove-reviewer", "title", "repo"}},
		texts: []string{"-b", "--body", "-t", "--title"},
		files: []string{"-F", "--body-file", "--attach"},
	}
	ghReleaseNotes = []string{"-n", "--notes", "-t", "--title"}
	ghVerbs        = map[string]ghVerb{
		"gist create": {spec: pubArgSpec{short: "df", long: []string{"desc", "filename"}},
			texts: []string{"-d", "--desc"}, operands: 1, stdinBare: true},
		"gist edit": {spec: pubArgSpec{short: "adfr", long: []string{"add", "desc", "filename", "remove"}},
			texts: []string{"-d", "--desc"}, files: []string{"-a", "--add"}, operands: 2},
		"release create": {spec: pubArgSpec{short: "tnFR", long: []string{"title", "notes", "notes-file", "target",
			"discussion-category", "notes-start-tag", "repo"}},
			texts: ghReleaseNotes, files: []string{"-F", "--notes-file"}, operands: 2},
		"release edit": {spec: pubArgSpec{short: "tnFR", long: []string{"title", "notes", "notes-file", "tag", "target",
			"discussion-category", "repo"}},
			texts: ghReleaseNotes, files: []string{"-F", "--notes-file"}},
		"release upload": {spec: pubArgSpec{short: "R", long: []string{"repo"}}, operands: 2},
		"issue create":   ghIssueCreate,
		"issue edit":     ghIssueEdit,
		"issue comment":  ghComment,
		"issue close": {spec: pubArgSpec{short: "crR", long: []string{"comment", "duplicate-of", "reason", "repo"}},
			texts: []string{"-c", "--comment"}},
		"pr create":  ghPrCreate,
		"pr edit":    ghPrEdit,
		"pr comment": ghComment,
		"pr review": {spec: pubArgSpec{short: "bFR", long: []string{"body", "body-file", "repo"}},
			texts: []string{"-b", "--body"}, files: []string{"-F", "--body-file"}},
		"pr merge": {spec: pubArgSpec{short: "AbFtR", long: []string{"author-email", "body", "body-file", "match-head-commit", "subject", "repo"}},
			texts: []string{"-b", "--body", "-t", "--subject"}, files: []string{"-F", "--body-file"}},
		"pr close": {spec: pubArgSpec{short: "cR", long: []string{"comment", "repo"}},
			texts: []string{"-c", "--comment"}},
		"repo create": {spec: pubArgSpec{short: "dghlrstp", long: []string{"description", "gitignore", "homepage",
			"license", "remote", "source", "team", "template"}},
			texts: []string{"-d", "--description", "-h", "--homepage"}},
		"repo edit": {spec: pubArgSpec{short: "dh", long: []string{"add-topic", "default-branch", "description", "homepage",
			"remove-topic", "squash-merge-commit-message", "visibility"}},
			texts: []string{"-d", "--description", "-h", "--homepage"}},
		"label create": {spec: pubArgSpec{short: "cdR", long: []string{"color", "description", "repo"}},
			texts: []string{"-d", "--description"}},
		"label edit": {spec: pubArgSpec{short: "cdnR", long: []string{"color", "description", "name", "repo"}},
			texts: []string{"-d", "--description", "-n", "--name"}},
	}
	// ghVerbAliases are the other names gh takes for a verb.
	ghVerbAliases = map[string]string{"gist new": "gist create", "release new": "release create", "issue new": "issue create", "pr new": "pr create"}
)

// ghArgs returns gh's subcommand and verb and the words after the verb, with
// the inherited -R/--repo option between them removed: gh release -R
// OWNER/REPO upload TAG FILE.
func ghArgs(words []shellToken) (sub, verb string, rest []shellToken, ok bool) {
	if len(words) < 2 || words[1].unresolved {
		return "", "", nil, false
	}
	sub = words[1].value
	rest = words[2:]
	for len(rest) > 0 {
		v := rest[0].value
		n := 0
		switch {
		case v == "-R" || v == "--repo":
			n = 2
		case strings.HasPrefix(v, "--repo="), strings.HasPrefix(v, "-R"):
			n = 1
		}
		if n == 0 || len(rest) < n {
			break
		}
		rest = rest[n:]
	}
	if len(rest) == 0 || rest[0].unresolved {
		return sub, "", nil, true
	}
	return sub, rest[0].value, rest[1:], true
}

// readGhPublish reads a gh command that sends text or files to GitHub: gh
// gist create|edit, gh release create|edit|upload, gh issue
// create|edit|comment|close, gh pr create|edit|comment|review|merge|close,
// gh repo create|edit, gh label create|edit and gh api with fields or
// --input.
func readGhPublish(words []shellToken) (PublishStep, bool) {
	step := PublishStep{Kind: "gh"}
	sub, verb, rest, ok := ghArgs(words)
	if !ok {
		return step, false
	}
	if sub == "api" {
		return readGhAPI(words[2:])
	}
	key := sub + " " + verb
	if a, ok := ghVerbAliases[key]; ok {
		key = a
	}
	v, ok := ghVerbs[key]
	if !ok {
		return step, false
	}
	opts, operands := parsePubArgs(rest, v.spec)
	if key == "pr create" {
		pubPrFill(&step, opts)
	}
	for _, o := range opts {
		switch {
		case slices.Contains(v.texts, o.name):
			addPubText(&step, o)
		case slices.Contains(v.files, o.name) && o.has:
			w := o.value
			// An attachment may carry alt text: FILE#TEXT.
			if o.name == "--attach" {
				if i := strings.IndexByte(w.value, '#'); i > 0 {
					w.value = w.value[:i]
				}
			}
			addPubFile(&step, w)
		}
	}
	if v.operands > 0 {
		files := operands[min(v.operands-1, len(operands)):]
		if v.stdinBare && len(files) == 0 {
			step.stdin = true
		}
		for _, w := range expandBraceWords(files) {
			// A release asset may carry a display label: FILE#LABEL.
			if key == "release create" || key == "release upload" {
				if i := strings.IndexByte(w.value, '#'); i > 0 {
					w.value = w.value[:i]
				}
			}
			if !w.unresolved && hasUnquotedGlob(w.raw) && strings.ContainsAny(w.value, "*?[") {
				step.Globs = append(step.Globs, w.value)
				continue
			}
			addPubFile(&step, w)
		}
	}
	return step, true
}

// pubPrFill reads gh pr create --fill, --fill-first and --fill-verbose
// (-f): gh writes the title and body from the messages of the commits of
// the head branch that the base branch does not hold.
func pubPrFill(step *PublishStep, opts []pubOpt) {
	fill, unknown := false, false
	l := PublishLog{Fill: true}
	for _, o := range opts {
		switch o.name {
		case "-f", "--fill", "--fill-first", "--fill-verbose":
			fill = fill || !o.has || o.value.value != "false"
		case "-B", "--base", "-H", "--head":
			if !o.has {
				continue
			}
			if o.value.unresolved {
				unknown = true
				continue
			}
			if o.name == "-B" || o.name == "--base" {
				l.Base = o.value.value
				continue
			}
			// --head OWNER:BRANCH names a branch of a fork.
			h := o.value.value
			if _, b, ok := strings.Cut(h, ":"); ok {
				h = b
			}
			l.Revs = []string{h}
		}
	}
	switch {
	case fill && unknown:
		step.Unread = append(step.Unread, "the commits of a branch named by a variable")
	case fill:
		step.Logs = append(step.Logs, l)
	}
}

// readGhAPI reads gh api: the file of --input, the value of each -f/--raw-field
// and of each -F/--field, which is a file after "@".
func readGhAPI(args []shellToken) (PublishStep, bool) {
	step := PublishStep{Kind: "gh"}
	opts, _ := parsePubArgs(args, pubArgSpec{
		short: "XHfFqtp",
		long:  []string{"method", "header", "raw-field", "field", "input", "jq", "template", "hostname", "cache", "preview"},
	})
	for _, o := range opts {
		if !o.has {
			continue
		}
		switch o.name {
		case "--input":
			addPubFile(&step, o.value)
		case "-F", "--field":
			if _, file, ok := strings.Cut(o.value.value, "=@"); ok {
				w := o.value
				w.value = file
				addPubFile(&step, w)
				continue
			}
			fallthrough
		case "-f", "--raw-field":
			w := o.value
			if _, val, ok := strings.Cut(w.value, "="); ok && !w.unresolved {
				w.value = val
			}
			addPubText(&step, pubOpt{name: o.name, value: w, has: true})
		}
	}
	if len(step.Files) == 0 && len(step.Texts) == 0 && len(step.Unread) == 0 && !step.stdin {
		return step, false
	}
	return step, true
}

// readGhRepoPush reads gh repo create --push: it pushes the commits of the
// repository of --source (default ".") to a new repository, which holds
// nothing yet.
func readGhRepoPush(words []shellToken) (PublishStep, bool) {
	sub, verb, rest, ok := ghArgs(words)
	if !ok || sub != "repo" || (verb != "create" && verb != "new") {
		return PublishStep{}, false
	}
	opts, _ := parsePubArgs(rest, ghVerbs["repo create"].spec)
	push := false
	step := PublishStep{Kind: "git-push", RemoteUnknown: true}
	for _, o := range opts {
		switch o.name {
		case "--push":
			push = !o.has || o.value.value != "false"
		case "-s", "--source":
			if !o.has {
				continue
			}
			if d, ok := publishDirWord(o.value); ok {
				step.Dirs = []string{d}
			} else {
				step.DirUnknown = true
			}
		}
	}
	return step, push
}
