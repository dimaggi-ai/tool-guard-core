package main

// The publish-content scan of `tg hook`. Before a shell call that stages,
// commits, pushes or uploads content to GitHub (git add, git commit, git
// push, gh gist, gh release, gh api --input), the hook reads the content the
// command would publish and looks for keys in a known provider format
// (engine.ScanPublishFile). Only the verdict goes into the call:
//
//	parameters.publish_scan = {"status": "clean"|"found"|"incomplete"|"skipped",
//	                           "findings": [{"file": ..., "rule": ...}], "note": ...}
//
// The content itself never enters the envelope. The envelope is the input of
// every policy and of the -escalation-reviewer program, which runs outside
// the hook (hook_reviewer.go), so a key found here must not travel there.
// coding_agent_secret_egress.yaml denies a call whose status is "found".
//
// engine.ReadPublishCommand also reads the commands run through another
// one (sh -c, eval, find -exec, an alias) and the variables the command
// assigns. A git subcommand git does not have is looked up with one git
// config --get alias.NAME, the only git command here that reads the user's
// configuration (publishGitEnvUserConfig); the command the alias runs is
// read and scanned like the call's own.
//
// Git runs with a fixed environment and fixed options (publishGitArgs), read
// commands only, and never a command that runs the repository's own filters
// or hooks: `git diff HEAD` and `git status` run filter.<name>.clean, so the
// changes of tracked files are found by hashing the files here and reading
// the index blobs with `git cat-file blob`.

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
	"github.com/dimaggi-ai/tool-guard-core/pkg/engine"
)

// publishScanBudget is the time the whole scan of one call may take: every
// git command and every file read. A scan that runs out of time ends with
// status "incomplete". A variable so tests can change it.
var publishScanBudget = 500 * time.Millisecond

const (
	// publishScanRuleID is the rule of coding_agent_secret_egress.yaml that
	// denies a call whose scan found a key. When it denies, the hook adds the
	// files and rule ids to the reason.
	publishScanRuleID = "rule-key-content-to-github"
	// publishScanParam is the parameter the hook owns. A value the agent
	// sends under this name is removed.
	publishScanParam = "publish_scan"

	publishScanFileCap     = 256 << 10 // bytes scanned of one file
	publishScanTotalCap    = 1 << 20   // bytes scanned in one call
	publishScanMaxFiles    = 200       // files scanned in one call
	publishScanLineCap     = 4 << 10   // a longer line is scanned in windows of this size
	publishScanLineOverlap = 1 << 10   // bytes two windows of a long line share
	publishScanOutCap      = 4 << 20   // bytes read from one git command
	publishScanMaxFindings = 20
	publishScanMaxCommits  = 50
)

// publishScanVerdict is the value of parameters.publish_scan.
type publishScanVerdict struct {
	Status   string                  `json:"status"`
	Findings []engine.PublishFinding `json:"findings"`
	Note     string                  `json:"note,omitempty"`
	// Cause says why a scan is incomplete: "command" when the command
	// itself publishes content its text does not show (standard input from
	// a program, a directory or file name built from a variable, a file
	// that is not a regular file, git not on PATH), "limit" when a cap, the time budget or
	// an unreadable repository stopped the scan. Set only with status
	// "incomplete".
	Cause string `json:"cause,omitempty"`
}

// The causes of an incomplete scan.
const (
	publishCauseCommand = "command"
	publishCauseLimit   = "limit"
)

// attachPublishScan removes any publish_scan parameter the agent sent and,
// when scan is true and env is a shell call whose command publishes to
// GitHub, sets parameters.publish_scan to the verdict of the scan. It
// changes env.Parameters in place and returns the verdict, or nil when the
// command publishes nothing (the key is then absent).
//
// The caller runs it on the base envelope BEFORE the alias variants are
// built (newHookEnvelopeSet), so every variant starts from parameters that
// already hold this verdict and no variant holds a value the agent wrote.
func attachPublishScan(env *domain.ActionEnvelope, harnessCwd string, scan bool) *publishScanVerdict {
	var params map[string]json.RawMessage
	if env == nil || json.Unmarshal(env.Parameters, &params) != nil || params == nil {
		return nil
	}
	changed := false
	for k := range params {
		// A flattened key "publish_scan.status" would resolve before the
		// nested value the hook writes, so it goes too.
		if k == publishScanParam || strings.HasPrefix(k, publishScanParam+".") {
			delete(params, k)
			changed = true
		}
	}
	var verdict *publishScanVerdict
	if scan && dispatchShellTool(env) {
		dirs, dirNote := publishWorkDirs(params, harnessCwd)
		verdict = scanPublishContentIn(publishCommands(params), dirs, dirNote)
	}
	if verdict != nil {
		b, err := json.Marshal(verdict)
		if err == nil {
			params[publishScanParam] = b
			changed = true
		}
	}
	if changed {
		if b, err := json.Marshal(params); err == nil {
			env.Parameters = b
		}
	}
	return verdict
}

// publishCommands returns the distinct command strings of the call: every
// parameter of the command family, so each alias variant is covered by the
// one verdict.
func publishCommands(params map[string]json.RawMessage) []string {
	var keys []string
	for k := range params {
		if commandAliasNames[normParamName(k)] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var out []string
	seen := map[string]bool{}
	for _, k := range keys {
		var s string
		if json.Unmarshal(params[k], &s) != nil || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// publishWorkDirs returns the directories the command may run in: each
// working directory in the tool input, placed under the harness directory
// when relative, and the harness directory. Which one the harness uses is not
// known from the payload (Codex runs a call in its "workdir"; Claude Code
// ignores a "cwd" key in the tool input), so the scan reads every one. note
// is set when a directory cannot be placed or none is known.
func publishWorkDirs(params map[string]json.RawMessage, harnessCwd string) (dirs []string, note string) {
	var named []string
	for k, v := range params {
		switch normParamName(k) {
		case "cwd", "workdir", "workingdir", "workingdirectory":
			var s string
			if json.Unmarshal(v, &s) == nil && s != "" && !containsString(named, s) {
				named = append(named, s)
			}
		}
	}
	sort.Strings(named)
	add := func(d string) {
		if !containsString(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	for _, d := range named {
		switch {
		case filepath.IsAbs(d):
			add(filepath.Clean(d))
		case filepath.IsAbs(harnessCwd):
			add(filepath.Join(harnessCwd, d))
		default:
			return nil, "the harness reported no working directory"
		}
	}
	if filepath.IsAbs(harnessCwd) {
		add(filepath.Clean(harnessCwd))
	}
	if len(dirs) == 0 {
		return nil, "the harness reported no working directory"
	}
	return dirs, ""
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// scanPublishContent scans what the commands publish when run in dir. It
// returns nil when no command publishes anything: a command without git add,
// commit, push or a gh upload starts no process and reads no file.
func scanPublishContent(commands []string, dir, dirNote string) *publishScanVerdict {
	return scanPublishContentIn(commands, []string{dir}, dirNote)
}

// scanPublishContentIn is scanPublishContent for a call that may run in
// more than one directory: each step is scanned in each of dirs.
func scanPublishContentIn(commands []string, dirs []string, dirNote string) *publishScanVerdict {
	if len(dirs) == 0 {
		dirs = []string{""}
	}
	var steps []engine.PublishStep
	for _, c := range commands {
		steps = append(steps, engine.ReadPublishCommand(c).Steps...)
	}
	if len(steps) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), publishScanBudget)
	defer cancel()
	s := &publishScanner{ctx: ctx, repos: map[string]*publishRepo{}, seenFile: map[string]bool{}, seenFinding: map[engine.PublishFinding]bool{}}
	for _, st := range steps {
		for _, dir := range dirs {
			if ctx.Err() != nil {
				break
			}
			s.step(dir, dirNote, st)
		}
	}
	if ctx.Err() != nil {
		s.incomplete(fmt.Sprintf("the scan did not end in %s", publishScanBudget))
	}
	return s.verdict()
}

// publishScanner holds the state of one scan.
type publishScanner struct {
	ctx          context.Context
	gitPath      string
	notes        []string
	cmdNotes     []string // notes of content the command hides (publishCauseCommand)
	findings     []engine.PublishFinding
	seenFinding  map[engine.PublishFinding]bool
	files        int
	bytes        int
	checked      bool // a repository or a file was read
	notRepo      bool // a git command ran outside a work tree
	noDir        bool // a step's directory does not exist
	repos        map[string]*publishRepo
	seenFile     map[string]bool
	userConfig   bool // git reads the system and user configuration (alias lookup)
	aliasDepth   int  // git aliases expanded around the current step
	aliasLookups int  // git config --get alias.NAME calls of this scan
	messageBytes int  // bytes of commit messages scanned (publishMessageCap)
	strictFiles  int  // skipped files scanned for the strict formats
	strictBytes  int  // their bytes (publishStrictTotalCap)
	strictHashes int  // tracked skipped files hashed (publishStrictMaxHashes)
	// maybeCreated is set while the files of a step that an earlier
	// command may create are scanned: a missing file is then not safe.
	maybeCreated bool
}

// publishMaxAliasDepth is the number of git aliases expanded one inside
// the other.
const publishMaxAliasDepth = 4

// publishMaxAliasLookups is the number of git aliases one scan looks up.
const publishMaxAliasLookups = 8

// publishMaxGlobFiles is the number of files one glob operand may name.
const publishMaxGlobFiles = 200

// publishRepo is a work tree, read once per directory.
type publishRepo struct {
	top    string
	format string // object format: sha1 or sha256
}

// incomplete notes a part the scan could not read because of a limit.
func (s *publishScanner) incomplete(note string) {
	if !containsString(s.notes, note) {
		s.notes = append(s.notes, note)
	}
}

// incompleteCommand notes content the command publishes that its text does
// not show.
func (s *publishScanner) incompleteCommand(note string) {
	s.incomplete(note)
	if !containsString(s.cmdNotes, note) {
		s.cmdNotes = append(s.cmdNotes, note)
	}
}

func (s *publishScanner) addFindings(fs []engine.PublishFinding) {
	for _, f := range fs {
		if s.seenFinding[f] {
			continue
		}
		if len(s.findings) >= publishScanMaxFindings {
			s.incomplete(fmt.Sprintf("more than %d findings: the first %d are listed", publishScanMaxFindings, publishScanMaxFindings))
			return
		}
		s.seenFinding[f] = true
		s.findings = append(s.findings, f)
	}
}

func (s *publishScanner) verdict() *publishScanVerdict {
	v := &publishScanVerdict{Findings: s.findings}
	if v.Findings == nil {
		v.Findings = []engine.PublishFinding{}
	}
	note := strings.Join(s.notes, "; ")
	if len(note) > 500 {
		note = note[:500]
	}
	switch {
	case len(s.findings) > 0:
		v.Status, v.Note = "found", note
	case len(s.notes) > 0:
		v.Status, v.Note, v.Cause = "incomplete", note, publishCauseLimit
		if len(s.cmdNotes) > 0 {
			v.Cause = publishCauseCommand
		}
	case s.notRepo && !s.checked:
		v.Status, v.Note = "skipped", "not a git repository"
	case s.noDir && !s.checked:
		v.Status, v.Note = "skipped", "the directory does not exist"
	default:
		v.Status = "clean"
	}
	return v
}

// step scans the content of one git or gh command. base is the directory
// of the call; baseNote, when set, says why it is not known.
func (s *publishScanner) step(base, baseNote string, st engine.PublishStep) {
	// The text the command carries needs no directory. It does not make a
	// scan outside a repository count as a repository read.
	checked := s.checked
	for _, t := range st.Texts {
		s.scanLines("(command) "+t.Name, splitLines([]byte(t.Text)), false, nil)
	}
	s.checked = checked
	for _, u := range st.Unread {
		s.incompleteCommand(u + " is not scanned")
	}
	if st.Kind == "unread" {
		return
	}
	if !publishStepNeedsDir(st) {
		s.maybeCreated = st.MaybeCreated
		for _, f := range st.Files {
			s.scanNamedFile("", f)
		}
		s.maybeCreated = false
		return
	}
	if baseNote != "" {
		s.incomplete(baseNote)
		return
	}
	dirs, ok := s.stepDirs(base, st)
	if !ok {
		return
	}
	for _, dir := range dirs {
		if s.ctx.Err() != nil {
			return
		}
		s.stepIn(dir, st)
	}
}

// publishStepNeedsDir reports whether the step reads anything relative to
// its directory: a repository, or a file named by a relative path.
func publishStepNeedsDir(st engine.PublishStep) bool {
	if st.Kind == "unread" {
		return false
	}
	if st.Kind != "gh" && st.Kind != "git-tag" && st.Kind != "git-patch" || len(st.Globs) > 0 || len(st.Diffs) > 0 || len(st.Logs) > 0 || len(st.SourceRevs) > 0 {
		return true
	}
	for _, f := range st.Files {
		if !filepath.IsAbs(f) && f != "~" && !strings.HasPrefix(f, "~/") {
			return true
		}
	}
	return false
}

// stepIn scans the content of one step run in dir.
func (s *publishScanner) stepIn(dir string, st engine.PublishStep) {
	if len(st.SourceRevs) > 0 {
		if repo := s.repo(dir); repo != nil {
			s.sourceRevs(dir, st.SourceRevs)
		}
	}
	if st.Kind == "git-revs" {
		return
	}
	if st.Kind == "gh" || st.Kind == "git-tag" || st.Kind == "git-patch" {
		s.maybeCreated = st.MaybeCreated
		for _, f := range st.Files {
			s.scanNamedFile(dir, f)
		}
		s.maybeCreated = false
		s.globs(dir, st.Globs)
		if len(st.Diffs) > 0 || len(st.Logs) > 0 {
			if repo := s.repo(dir); repo != nil {
				s.diffs(repo, dir, st.Diffs)
				s.logs(dir, st.Logs)
			}
		}
		return
	}
	switch st.Kind {
	case "git-alias":
		s.gitAlias(dir, st)
		return
	case "git-send-email":
		s.sendEmail(dir, st)
		return
	}
	repo := s.repo(dir)
	if repo == nil {
		return
	}
	switch st.Kind {
	case "git-add":
		if st.PathsUnknown {
			s.pathsUnknown(repo, dir, st)
		}
		specs := st.Paths
		if len(specs) == 0 {
			if !st.All && !st.Update {
				return // git add with no pathspec adds nothing
			}
			specs = []string{":/"}
		}
		if !st.Update {
			s.untracked(repo, dir, specs, st.Force)
		}
		s.tracked(repo, dir, specs)
	case "git-commit":
		for _, f := range st.Files {
			s.scanNamedFile(dir, f) // the message file of -F
		}
		s.diffs(repo, dir, st.Diffs)
		s.logs(dir, st.Logs)
		switch {
		case st.All:
			s.tracked(repo, dir, []string{":/"})
		case len(st.Paths) > 0:
			s.tracked(repo, dir, st.Paths)
		}
		s.staged(dir)
	case "git-push":
		s.pushed(dir, st)
	}
}

// pathsUnknown scans what git add could add when a pathspec is not known
// (a variable, a substitution, xargs): everything git add -A adds. A key
// it finds is not a finding, since the path may not name that file: the
// scan is incomplete and names the file.
func (s *publishScanner) pathsUnknown(repo *publishRepo, dir string, st engine.PublishStep) {
	findings, seenFinding, seenFile, notes := s.findings, s.seenFinding, s.seenFile, len(s.notes)
	s.findings, s.seenFinding, s.seenFile = nil, map[engine.PublishFinding]bool{}, map[string]bool{}
	if !st.Update {
		s.untracked(repo, dir, []string{":/"}, st.Force)
	}
	s.tracked(repo, dir, []string{":/"})
	found := s.findings
	s.findings, s.seenFinding, s.seenFile = findings, seenFinding, seenFile
	for _, f := range found {
		s.incompleteCommand(fmt.Sprintf("git add names a path the scan could not resolve; %s holds a key (%s) and may be added", f.File, f.Rule))
	}
	if len(s.notes) > notes+len(found) {
		// A limit stopped the scan of the files git add may add.
		s.incompleteCommand("a path built from a variable is not scanned")
	}
}

// globs scans the files an unquoted glob operand names, as the shell
// expands it in dir: at most publishMaxGlobFiles, dotfiles only for a
// pattern that starts with ".".
func (s *publishScanner) globs(dir string, globs []string) {
	for _, g := range globs {
		p, ok := publishExpandHome(g)
		if !ok {
			s.incomplete("the home directory is unknown")
			continue
		}
		pattern := p
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(dir, p)
		}
		matches, err := filepath.Glob(pattern)
		if err != nil {
			s.incompleteCommand("a file pattern the scan cannot read is not scanned")
			continue
		}
		n := 0
		for _, m := range matches {
			if strings.HasPrefix(filepath.Base(m), ".") && !strings.HasPrefix(filepath.Base(p), ".") {
				continue
			}
			if fi, err := os.Stat(m); err != nil || !fi.Mode().IsRegular() {
				continue
			}
			if n++; n > publishMaxGlobFiles {
				s.incomplete(fmt.Sprintf("a file pattern names more than %d files: the rest are not scanned", publishMaxGlobFiles))
				break
			}
			name := m
			if !filepath.IsAbs(p) {
				if rel, err := filepath.Rel(dir, m); err == nil {
					name = rel
				}
			}
			s.scanNamedFile(dir, name)
		}
	}
}

// diffs scans the lines git diff prints: the unstaged changes, the staged
// ones (--cached) or both (HEAD), under the paths of each diff. An operand
// that is not a file is a revision, whose diff the scan does not read.
func (s *publishScanner) diffs(repo *publishRepo, dir string, diffs []engine.PublishDiff) {
	for _, d := range diffs {
		paths := append([]string{}, d.Paths...)
		for _, p := range d.MaybePaths {
			if _, err := os.Lstat(filepath.Join(dir, p)); err != nil {
				s.incompleteCommand("the output of git diff with a revision is not scanned")
				continue
			}
			paths = append(paths, p)
		}
		specs := paths
		if len(specs) == 0 {
			specs = []string{":/"}
		}
		if d.Cached || d.Head {
			s.stagedPaths(dir, paths)
		}
		if !d.Cached {
			s.tracked(repo, dir, specs)
		}
	}
}

// gitAlias reads git NAME, a subcommand git does not have: when git config
// holds alias.NAME, the command the alias runs is read and scanned. No
// alias: git fails, and nothing is published.
func (s *publishScanner) gitAlias(dir string, st engine.PublishStep) {
	if s.aliasDepth >= publishMaxAliasDepth || s.aliasLookups >= publishMaxAliasLookups {
		s.incompleteCommand("a git alias inside other git aliases is not scanned")
		return
	}
	s.aliasLookups++
	s.userConfig = true
	out, err := s.git(dir, "config", "--get", "alias."+st.Alias)
	s.userConfig = false
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 1 {
			return // no such alias
		}
		s.gitFailed(err)
		return
	}
	value := strings.TrimRight(string(out), "\n")
	var text string
	if v, ok := strings.CutPrefix(value, "!"); ok {
		text = v + " " + st.AliasArgs
	} else {
		text = "git " + st.GitPrefix + " " + value + " " + st.AliasArgs
	}
	s.aliasDepth++
	defer func() { s.aliasDepth-- }()
	steps := engine.ReadPublishCommand(text).Steps
	if len(steps) == 0 && engine.PublishVerbText(value) {
		s.incompleteCommand("git alias " + st.Alias + " runs a command the scan cannot read")
	}
	for _, nested := range steps {
		if s.ctx.Err() != nil {
			return
		}
		s.step(dir, "", nested)
	}
}

// stepDirs places each directory list of the step (cd, git -C) under base
// and returns the directories that exist. After `cd X; cmd` the step may
// run in X or in base, and both are scanned. A directory that does not
// exist is left out: the step cannot run there.
func (s *publishScanner) stepDirs(base string, st engine.PublishStep) ([]string, bool) {
	if st.DirUnknown {
		s.incompleteCommand("the command changes directory in a way its text does not show (a variable, --git-dir, GIT_* variables or a wrapper that changes directory)")
		return nil, false
	}
	var out []string
	for _, list := range append([][]string{st.Dirs}, st.AltDirs...) {
		dir := base
		for _, d := range list {
			p, ok := publishExpandHome(d)
			if !ok {
				s.incomplete("the home directory is unknown")
				return nil, false
			}
			if filepath.IsAbs(p) {
				dir = filepath.Clean(p)
			} else {
				dir = filepath.Join(dir, p)
			}
		}
		if containsString(out, dir) {
			continue
		}
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			s.noDir = true
			continue
		}
		out = append(out, dir)
	}
	return out, true
}

// publishExpandHome replaces a leading "~" or "~/" with the home directory.
func publishExpandHome(p string) (string, bool) {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p, true
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", false
	}
	return filepath.Join(home, p[1:]), true
}

// repo returns the work tree that holds dir, or nil.
func (s *publishScanner) repo(dir string) *publishRepo {
	if r, ok := s.repos[dir]; ok {
		return r
	}
	s.repos[dir] = nil
	out, err := s.git(dir, "rev-parse", "--is-inside-work-tree", "--show-toplevel", "--show-object-format")
	if err != nil {
		if strings.Contains(err.Error(), "not a git repository") {
			s.notRepo = true
		} else {
			s.incomplete("git could not read the repository")
		}
		return nil
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) != 3 || lines[0] != "true" || !filepath.IsAbs(lines[1]) {
		s.incomplete("git could not read the repository")
		return nil
	}
	if lines[2] != "sha1" && lines[2] != "sha256" {
		s.incomplete("the repository object format " + lines[2] + " is not supported")
		return nil
	}
	r := &publishRepo{top: lines[1], format: lines[2]}
	s.repos[dir] = r
	s.checked = true
	return r
}

// untracked scans the files `git add` would add that git does not track:
// every file under the pathspecs that is not ignored, in full. With force
// (git add -f) the ignored files are added and scanned too.
func (s *publishScanner) untracked(repo *publishRepo, dir string, specs []string, force bool) {
	args := []string{"ls-files", "-z", "--others", "--full-name"}
	if !force {
		args = append(args, "--exclude-standard")
	}
	out, err := s.git(dir, append(append(args, "--"), specs...)...)
	if err != nil {
		s.gitFailed(err)
		return
	}
	for _, rel := range splitNUL(out) {
		if s.ctx.Err() != nil {
			return
		}
		abs := filepath.Join(repo.top, filepath.FromSlash(rel))
		if s.seenFile[abs] {
			continue
		}
		s.seenFile[abs] = true
		if engine.PublishSkip(rel, nil) {
			s.strictFile(rel, abs, false) // a lock file or vendored code
			continue
		}
		s.scanWholeFile(rel, abs)
	}
}

// tracked scans the lines that tracked files under the pathspecs have and
// their index blobs do not. A file is compared by its git blob hash,
// computed here from the worktree bytes; git is asked only for the index
// entries and the blobs, which runs no filter.
func (s *publishScanner) tracked(repo *publishRepo, dir string, specs []string) {
	out, err := s.git(dir, append([]string{"ls-files", "-z", "-s", "--full-name", "--"}, specs...)...)
	if err != nil {
		s.gitFailed(err)
		return
	}
	for _, entry := range splitNUL(out) {
		if s.ctx.Err() != nil {
			return
		}
		meta, rel, ok := strings.Cut(entry, "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 3 {
			s.incomplete("git printed an index entry the scan cannot read")
			continue
		}
		mode, sha, stage := f[0], f[1], f[2]
		if mode == "160000" {
			continue // a submodule
		}
		// A symlink in the index is scanned like a file: when the work
		// tree holds a regular file at its path, git add stages that file.
		// When it is still a symlink, hashFile skips it.
		if stage != "0" {
			s.incomplete("a file with a merge conflict is not scanned")
			continue
		}
		abs := filepath.Join(repo.top, filepath.FromSlash(rel))
		if s.seenFile[abs] {
			continue
		}
		if engine.PublishSkip(rel, nil) {
			// A lock file or vendored code: scanned in full for the strict
			// formats when it changed, within publishStrictMaxHashes.
			if s.strictHashes < publishStrictMaxHashes {
				s.strictHashes++
				if _, sum, ok := s.hashFile(abs, repo.format); ok && sum != sha {
					s.seenFile[abs] = true
					s.strictFile(rel, abs, false)
				}
			}
			continue
		}
		head, sum, ok := s.hashFile(abs, repo.format)
		if !ok || sum == sha {
			continue // missing, not a regular file, or unchanged
		}
		s.seenFile[abs] = true
		if engine.PublishSkip(rel, head) {
			s.strictFile(rel, abs, false) // a binary file with an image, font or program name
			continue
		}
		blob, blobTruncated, err := s.readBlob(dir, sha)
		if err != nil {
			s.gitFailed(err)
			continue
		}
		data, truncated, res := s.readFile(abs, false)
		if res != readOK {
			s.incomplete("a file could not be read")
			continue
		}
		if truncated || blobTruncated {
			// The change may lie past the part that was read, where the
			// two starts are equal and no line counts as added.
			s.checked = true
			s.incomplete("a file over 256 KiB is scanned in part")
		}
		s.scanLines(rel, addedLines(blob, data), truncated, head)
	}
}

// readBlob returns the first publishScanFileCap bytes of the blob sha.
// truncated is true when the blob is longer.
func (s *publishScanner) readBlob(dir, sha string) (data []byte, truncated bool, err error) {
	out, err := s.gitOut(dir, publishScanFileCap+1, "cat-file", "blob", sha)
	switch {
	case errors.Is(err, errPublishOutputCapped):
		return out[:min(len(out), publishScanFileCap)], true, nil
	case err != nil:
		return nil, false, err
	}
	return out, false, nil
}

// staged scans the lines `git commit` would add: the staged changes.
func (s *publishScanner) staged(dir string) {
	s.stagedPaths(dir, nil)
}

// stagedPaths scans the staged changes under paths (all when none).
func (s *publishScanner) stagedPaths(dir string, paths []string) {
	args := []string{"diff", "--cached", "-U0", "--full-index", "--no-ext-diff", "--no-textconv", "--no-renames", "--no-color",
		"--no-relative", "--src-prefix=a/", "--dst-prefix=b/"}
	if len(paths) > 0 {
		args = append(append(args, "--"), paths...)
	}
	out, err := s.git(dir, args...)
	if err != nil {
		s.gitFailed(err)
		return
	}
	s.scanDiff(dir, out)
}

// pushed scans what `git push` would send: the lines added by the commits
// of HEAD, of the named refs and of the refs of --all, --branches, --tags
// or --mirror that the remote-tracking refs of the target remote do not
// hold (at most the newest publishScanMaxCommits), and the messages of the
// annotated tags it names. When the target remote is not known (a URL that
// no remote has, a path, a variable), no commit counts as already sent.
func (s *publishScanner) pushed(dir string, st engine.PublishStep) {
	var refs []string
	if _, err := s.git(dir, "rev-parse", "--verify", "-q", "HEAD"); err == nil {
		refs = append(refs, "HEAD")
	}
	for _, r := range st.Revs {
		if r == "" || strings.HasPrefix(r, "-") || containsString(refs, r) {
			continue
		}
		// A ref that does not exist makes git push fail, and rev-list too.
		if _, err := s.git(dir, "rev-parse", "--verify", "-q", "--end-of-options", r+"^{object}"); err != nil {
			continue
		}
		refs = append(refs, r)
	}
	opts := st.RevOptions
	if len(st.Revs) == 0 && len(opts) == 0 {
		opts = s.pushConfigRefs(dir, st)
	}
	for _, o := range opts {
		if !containsString(refs, o) {
			refs = append(refs, o)
		}
	}
	s.pushedTags(dir, st, opts)
	if len(refs) == 0 {
		return // no commit yet
	}
	s.scanCommits(dir, append(append([]string{}, refs...), s.pushRemoteExclude(dir, st)...), "to push")
}

// sourceRevs scans the commits of revs (engine.PublishStep.SourceRevs)
// that HEAD and the remote-tracking refs do not hold: a command such as
// git merge REV, run before a git commit or git push of the same command,
// brings them into what that step publishes. A revision that names no
// commit is left out.
func (s *publishScanner) sourceRevs(dir string, revs []string) {
	var set []string
	for _, r := range revs {
		if r == "--branches" || r == "--tags" {
			set = append(set, r)
			continue
		}
		if r == "" || strings.HasPrefix(r, "-") || containsString(set, r) {
			continue
		}
		if _, err := s.git(dir, "rev-parse", "--verify", "-q", "--end-of-options", r+"^{commit}"); err != nil {
			continue
		}
		set = append(set, r)
	}
	if len(set) == 0 {
		return
	}
	set = append(set, "--not", "--remotes")
	if _, err := s.git(dir, "rev-parse", "--verify", "-q", "HEAD"); err == nil {
		set = append(set, "HEAD")
	}
	s.scanCommits(dir, set, "that the command brings in")
}

// scanCommits scans the lines added by the commits of the rev-list
// arguments set, and their messages: at most the newest
// publishScanMaxCommits. what names the commits in a note.
func (s *publishScanner) scanCommits(dir string, set []string, what string) {
	count, err := s.git(dir, append(append([]string{"rev-list", "--count", fmt.Sprintf("--max-count=%d", publishScanMaxCommits+1)}, set...), "--")...)
	if err != nil {
		s.gitFailed(err)
		return
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(count)))
	if err != nil {
		s.incomplete("git printed a commit count the scan cannot read")
		return
	}
	if n > publishScanMaxCommits {
		s.incomplete(fmt.Sprintf("more than %d commits %s: the newest %d are scanned", publishScanMaxCommits, what, publishScanMaxCommits))
	}
	if n == 0 {
		return
	}
	// --cc prints, for a merge commit, the lines that differ from every
	// parent: what the merge itself adds. Plain -p prints nothing for it.
	// The message follows "commit HASH" with each line indented by one
	// space (%w), so no line of it reads as a line of the diff.
	out, err := s.git(dir, append(append([]string{"log", "-p", "--cc", "-n", strconv.Itoa(publishScanMaxCommits), "-U0",
		"--full-index", "--no-ext-diff", "--no-textconv", "--no-renames", "--no-color", "--no-relative",
		"--src-prefix=a/", "--dst-prefix=b/", publishPushFormat}, set...), "--")...)
	if err != nil {
		s.gitFailed(err)
		return
	}
	s.scanDiff(dir, out)
	s.scanMessages(pushedMessages(out))
}

// publishMessageCap is the number of bytes of commit messages one scan
// reads. Messages do not count toward the file caps.
const publishMessageCap = 256 << 10

// scanMessages scans commit messages, within publishMessageCap in all.
func (s *publishScanner) scanMessages(msgs []pushedMessage) {
	for _, m := range msgs {
		text := strings.Join(m.lines, "\n")
		if s.messageBytes += len(text); s.messageBytes > publishMessageCap {
			s.incomplete("more than 256 KiB of commit messages: the rest is not scanned")
			return
		}
		var b strings.Builder
		for _, line := range m.lines {
			for _, w := range publishLineWindows(line) {
				b.WriteString(w)
				b.WriteByte('\n')
			}
		}
		s.checked = true
		found, _ := engine.ScanPublishFile(publishMessageName(m.hash), b.String())
		s.addFindings(found)
	}
}

// publishPushFormat is the --format of the git log of pushed: the hash,
// then the message with every line indented by one space.
const publishPushFormat = "--format=commit %H%n%w(0,1,1)%B"

// publishMessageName names a commit message in a finding.
func publishMessageName(hash string) string {
	return "commit " + hash[:min(len(hash), 12)] + " (message)"
}

// pushedMessage is the message of one commit in git log output of
// publishPushFormat.
type pushedMessage struct {
	hash  string
	lines []string
}

// pushedMessages returns the messages in git log output of
// publishPushFormat: the lines that start with a space right after a line
// "commit HASH". A diff run with -U0 has no line that starts with a space
// outside a merge's combined hunk, which never follows that line.
func pushedMessages(out []byte) []pushedMessage {
	var msgs []pushedMessage
	var cur *pushedMessage
	for _, line := range strings.Split(string(out), "\n") {
		if h, ok := strings.CutPrefix(line, "commit "); ok && isHexID(h) {
			msgs = append(msgs, pushedMessage{hash: h})
			cur = &msgs[len(msgs)-1]
			continue
		}
		if cur != nil && strings.HasPrefix(line, " ") {
			cur.lines = append(cur.lines, line[1:])
			continue
		}
		cur = nil
	}
	return msgs
}

// logs scans the messages of the commits of each log, at most
// publishScanMaxCommits of each.
func (s *publishScanner) logs(dir string, logs []engine.PublishLog) {
	for _, l := range logs {
		if s.ctx.Err() != nil {
			return
		}
		n := publishScanMaxCommits
		if l.Max > 0 && l.Max < n {
			n = l.Max
		}
		args := []string{"log", "-z", "--format=%H%n%B", fmt.Sprintf("--max-count=%d", n+1)}
		if l.NoWalk {
			args = append(args, "--no-walk=unsorted")
		}
		args = append(args, "--end-of-options")
		if len(l.Revs) == 0 {
			args = append(args, "HEAD")
		}
		args = append(args, l.Revs...)
		if l.Fill {
			if base := s.fillBase(dir, l.Base); base != "" {
				args = append(args, "^"+base)
			}
		}
		out, err := s.git(dir, append(args, "--")...)
		if err != nil {
			s.gitFailed(err)
			continue
		}
		recs := splitNUL(out)
		if len(recs) > n {
			recs = recs[:n]
			if n == publishScanMaxCommits {
				s.incomplete(fmt.Sprintf("more than %d commit messages: the newest %d are scanned", publishScanMaxCommits, publishScanMaxCommits))
			}
		}
		var msgs []pushedMessage
		for _, rec := range recs {
			h, msg, _ := strings.Cut(rec, "\n")
			msgs = append(msgs, pushedMessage{hash: h, lines: splitLines([]byte(msg))})
		}
		s.scanMessages(msgs)
	}
}

// fillBase returns the ref of the base branch of gh pr create --fill: the
// --base branch of origin or the local one, else the default branch of
// origin (origin/HEAD, main, master). "" when none exists: then every
// commit of the head counts.
func (s *publishScanner) fillBase(dir, base string) string {
	cands := []string{"refs/remotes/origin/HEAD", "refs/remotes/origin/main", "refs/remotes/origin/master", "refs/heads/main", "refs/heads/master"}
	if base != "" {
		cands = []string{"refs/remotes/origin/" + base, "refs/heads/" + base}
	}
	out, err := s.git(dir, append([]string{"for-each-ref", "--format=%(refname)"}, cands...)...)
	if err != nil {
		s.gitFailed(err)
		return ""
	}
	have := strings.Split(string(out), "\n")
	for _, c := range cands {
		if containsString(have, c) {
			return c
		}
	}
	return ""
}

// sendEmail scans what git send-email mails: each patch file in full. A
// directory or a revision (git format-patch makes the patches) is not
// scanned.
func (s *publishScanner) sendEmail(dir string, st engine.PublishStep) {
	for _, p := range st.Paths {
		abs, ok := publishExpandHome(p)
		if !ok {
			s.incomplete("the home directory is unknown")
			continue
		}
		if !filepath.IsAbs(abs) {
			abs = filepath.Join(dir, abs)
		}
		fi, err := os.Stat(abs)
		switch {
		case err == nil && fi.Mode().IsRegular():
			s.scanNamedFile(dir, p)
		case err == nil && fi.IsDir():
			s.incompleteCommand("a directory of patches git send-email sends is not scanned")
		default:
			s.incompleteCommand("the commits git send-email sends are not scanned")
		}
	}
}

// pushRemoteExclude returns the rev-list arguments that leave out what the
// target remote of st already holds: "--not --remotes=NAME". The target is
// the remote the command names, the configured remote whose URL it names,
// or, when it names none, the push remote of the current branch, else
// origin. It returns nil when the target is not known. A name with no
// remote-tracking refs excludes nothing.
func (s *publishScanner) pushRemoteExclude(dir string, st engine.PublishStep) []string {
	name := s.pushRemoteName(dir, st)
	// A remote name with a glob character would match other remotes.
	if name == "" || strings.ContainsAny(name, "*?[\\") {
		return nil
	}
	return []string{"--not", "--remotes=" + name}
}

// pushRemoteName returns the name of the remote git push sends to: the
// remote the command names, the configured remote whose URL it names, or,
// when it names none, the push remote of the current branch, else origin.
// It returns "" when the target is not known.
func (s *publishScanner) pushRemoteName(dir string, st engine.PublishStep) string {
	name := ""
	switch {
	case st.Remote == "" && st.RemoteUnknown:
	case st.Remote == "":
		heads, err := s.git(dir, "for-each-ref", "--format=%(HEAD)%(push:remotename)", "refs/heads")
		if err != nil {
			s.gitFailed(err)
			return ""
		}
		for _, line := range strings.Split(string(heads), "\n") {
			if r, ok := strings.CutPrefix(line, "*"); ok {
				name = r
			}
		}
		if name == "" {
			name = "origin" // the default of git push
		}
	case st.RemoteUnknown:
		// A URL or path: the remote configured with that URL, if any.
		out, err := s.git(dir, "remote", "-v")
		if err != nil {
			s.gitFailed(err)
			return ""
		}
		for _, line := range strings.Split(string(out), "\n") {
			n, rest, _ := strings.Cut(line, "\t")
			if url, _, ok := strings.Cut(rest, " ("); ok && url == st.Remote && name == "" {
				name = n
			}
		}
	default:
		name = st.Remote
	}
	return name
}

// pushConfigRefs returns the rev-list options for the refs a git push with
// no refspec sends by the repository and user configuration:
// "--branches --tags" when the target remote has remote.NAME.push
// refspecs, which may name any branch or tag, and "--branches" with
// push.default=matching, which sends every branch the remote also has.
// Otherwise git sends the current branch, which pushed scans already.
func (s *publishScanner) pushConfigRefs(dir string, st engine.PublishStep) []string {
	if name := s.pushRemoteName(dir, st); name != "" && !st.RemoteUnknown {
		if v, ok := s.userConfigValue(dir, "--get-all", "remote."+name+".push"); ok && strings.TrimSpace(v) != "" {
			return []string{"--branches", "--tags"}
		}
	}
	if v, ok := s.userConfigValue(dir, "--get", "push.default"); ok && strings.EqualFold(strings.TrimSpace(v), "matching") {
		return []string{"--branches"}
	}
	return nil
}

// pushFollowsTags reports whether git push sends the annotated tags that
// point into the commits it sends: --follow-tags, or push.followTags in
// the repository or user configuration.
func (s *publishScanner) pushFollowsTags(dir string, st engine.PublishStep) bool {
	if st.FollowTags {
		return true
	}
	v, ok := s.userConfigValue(dir, "--type=bool", "--get", "push.followTags")
	return ok && strings.TrimSpace(v) == "true"
}

// userConfigValue runs git config ARGS with the system and user
// configuration read (as git push reads them) and returns its output. ok
// is false when the setting is not there or git fails (noted).
func (s *publishScanner) userConfigValue(dir string, args ...string) (string, bool) {
	s.userConfig = true
	out, err := s.git(dir, append([]string{"config"}, args...)...)
	s.userConfig = false
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 {
			s.gitFailed(err) // exit code 1: not set
		}
		return "", false
	}
	return string(out), true
}

// pushedTags scans the messages of the annotated tags git push sends: the
// tags st.Revs names, and every tag when the refs sent (opts) include all
// tags (--tags, --mirror) or git push follows tags. A followed tag is sent
// when its commit is in the history of the refs pushed or of any ref the
// remote holds, and the remote's refs are not known here, so every tag is
// read. The remote may hold them already: no remote-tracking ref records
// tags.
func (s *publishScanner) pushedTags(dir string, st engine.PublishStep, opts []string) {
	all := containsString(opts, "--tags") || containsString(opts, "--all") || s.pushFollowsTags(dir, st)
	want := map[string]bool{}
	for _, r := range st.Revs {
		r = strings.TrimPrefix(r, "refs/")
		r = strings.TrimPrefix(r, "tags/")
		want["refs/tags/"+r] = true
	}
	if !all && len(want) == 0 {
		return
	}
	out, err := s.git(dir, "for-each-ref", "--format=%(objecttype) %(refname)%00%(contents)%00", "refs/tags")
	if err != nil {
		s.gitFailed(err)
		return
	}
	n := 0
	for _, rec := range strings.Split(string(out), "\x00\n") {
		head, msg, ok := strings.Cut(rec, "\x00")
		kind, ref, _ := strings.Cut(head, " ")
		if !ok || kind != "tag" || (!all && !want[ref]) {
			continue
		}
		if n++; n > publishScanMaxCommits {
			s.incomplete(fmt.Sprintf("more than %d annotated tags to push: the first %d are scanned", publishScanMaxCommits, publishScanMaxCommits))
			return
		}
		s.scanLines(ref+" (tag message)", splitLines([]byte(msg)), false, nil)
	}
}

// scanNamedFile scans a file a gh command uploads, or the message file of
// git commit -F, in full. The file may be anywhere.
func (s *publishScanner) scanNamedFile(dir, name string) {
	p, ok := publishExpandHome(name)
	if !ok {
		s.incomplete("the home directory is unknown")
		return
	}
	abs := p
	if !filepath.IsAbs(abs) {
		if dir == "" {
			return // publishStepNeedsDir sends a relative name only with a directory
		}
		abs = filepath.Join(dir, p)
	}
	abs = filepath.Clean(abs)
	if s.seenFile[abs] {
		return
	}
	s.seenFile[abs] = true
	display := filepath.ToSlash(filepath.Clean(name))
	if engine.PublishSkip(display, nil) {
		s.strictFile(display, abs, true) // a lock file or vendored code
		return
	}
	s.checked = true
	// gh reads the file a symlink points to, so the link is followed.
	data, truncated, res := s.readFile(abs, true)
	switch res {
	case readOK:
		s.scanLines(display, splitLines(data), truncated, data)
	case readMissing:
		// The command fails on a missing file, unless a command before it
		// creates the file.
		if s.maybeCreated {
			s.incompleteCommand("a file the command names does not exist yet and a command before it may create it")
		}
	case readNotRegular:
		s.incompleteCommand("a file the command names is not a regular file")
	default:
		s.incomplete("a file the command names could not be read")
	}
}

// scanWholeFile scans the file abs that git add would add, in full. A
// symlink is not followed: git adds the link, not the file it points to.
func (s *publishScanner) scanWholeFile(display, abs string) {
	data, truncated, res := s.readFile(abs, false)
	switch res {
	case readOK:
		s.scanLines(display, splitLines(data), truncated, data)
	case readFailed, readChanged:
		s.incomplete("a file could not be read")
	}
}

// scanDiff scans the added lines of git diff or git log -p output, file by
// file, so a finding names its file and the path allowlist applies. A file
// git printed as binary is read from its blob and scanned in full.
func (s *publishScanner) scanDiff(dir string, out []byte) {
	files, order, binaries, bad := parseAddedDiffLines(out)
	if bad {
		s.incomplete("git printed a binary file line the scan cannot read")
	}
	for _, name := range order {
		if s.ctx.Err() != nil {
			return
		}
		s.scanLines(name, files[name], false, linesHead(files[name]))
	}
	seen := map[string]bool{}
	for _, b := range binaries {
		if s.ctx.Err() != nil {
			return
		}
		if seen[b.blob] || engine.PublishSkip(b.name, nil) {
			continue
		}
		seen[b.blob] = true
		data, truncated, err := s.readBlob(dir, b.blob)
		if err != nil {
			s.gitFailed(err)
			continue
		}
		s.scanLines(b.name, splitLines(data), truncated, data)
	}
}

// linesHead returns the first engine.PublishBinaryProbe bytes of lines
// joined by newlines.
func linesHead(lines []string) []byte {
	var head []byte
	for _, l := range lines {
		if len(head) >= engine.PublishBinaryProbe {
			break
		}
		head = append(append(head, l...), '\n')
	}
	return head
}

// scanLines scans the lines of one file within the caps. head is the start
// of the file's content: a binary file with an image, font or program name
// is skipped (engine.PublishSkip).
func (s *publishScanner) scanLines(display string, lines []string, truncated bool, head []byte) {
	if len(lines) == 0 {
		return
	}
	if engine.PublishSkip(display, head) {
		s.strictLines(display, lines)
		return
	}
	if s.files >= publishScanMaxFiles {
		s.incomplete(fmt.Sprintf("more than %d files: the rest are not scanned", publishScanMaxFiles))
		return
	}
	if s.bytes >= publishScanTotalCap {
		s.incomplete("more than 1 MiB of content: the rest is not scanned")
		return
	}
	s.files++
	limit := min(publishScanFileCap, publishScanTotalCap-s.bytes)
	var b strings.Builder
lines:
	for _, line := range lines {
		for _, l := range publishLineWindows(line) {
			if b.Len()+len(l)+1 > limit {
				if limit < publishScanFileCap {
					s.incomplete("more than 1 MiB of content: the rest is not scanned")
				} else {
					truncated = true
				}
				break lines
			}
			b.WriteString(l)
			b.WriteByte('\n')
		}
	}
	if truncated {
		s.incomplete("a file over 256 KiB is scanned in part")
	}
	s.bytes += b.Len()
	s.checked = true
	found, _ := engine.ScanPublishFile(display, b.String())
	s.addFindings(found)
}

// publishStrictMaxFiles and publishStrictTotalCap bound the skipped files
// (lock files, vendored code, binary images) that one scan reads for the
// strict formats of engine.ScanPublishStrict. Past them the files stay
// skipped, as they were before the strict scan: no note.
// publishStrictMaxHashes bounds the tracked lock files and vendored files
// whose hash is computed to find the changed ones.
const (
	publishStrictMaxFiles  = 64
	publishStrictTotalCap  = 4 << 20
	publishStrictMaxHashes = 256
)

// strictLines scans the lines of a file the scan skips for the strict
// formats only. They do not count toward the file and content caps.
func (s *publishScanner) strictLines(display string, lines []string) {
	if s.strictFiles >= publishStrictMaxFiles || s.strictBytes >= publishStrictTotalCap {
		return
	}
	s.strictFiles++
	var b strings.Builder
lines:
	for _, line := range lines {
		for _, l := range publishLineWindows(line) {
			if s.strictBytes+b.Len()+len(l)+1 > publishStrictTotalCap {
				break lines
			}
			b.WriteString(l)
			b.WriteByte('\n')
		}
	}
	s.strictBytes += b.Len()
	s.addFindings(engine.ScanPublishStrict(display, b.String()))
}

// strictFile reads the file abs (following a symlink when follow is set)
// and scans it for the strict formats, within the strict caps.
func (s *publishScanner) strictFile(display, abs string, follow bool) {
	if s.strictFiles >= publishStrictMaxFiles || s.strictBytes >= publishStrictTotalCap {
		return
	}
	if data, _, res := s.readFile(abs, follow); res == readOK {
		s.strictLines(display, splitLines(data))
	}
}

// publishLineWindows splits a line longer than publishScanLineCap into
// windows of that size that overlap by publishScanLineOverlap bytes, so a
// key up to the overlap long lies whole in one window. The rules run on
// lines no longer than the cap.
func publishLineWindows(line string) []string {
	if len(line) <= publishScanLineCap {
		return []string{line}
	}
	var out []string
	for i := 0; ; i += publishScanLineCap - publishScanLineOverlap {
		end := min(i+publishScanLineCap, len(line))
		out = append(out, line[i:end])
		if end == len(line) {
			return out
		}
	}
}

func (s *publishScanner) gitFailed(err error) {
	switch {
	case errors.Is(err, errPublishOutputCapped):
		s.incomplete("git printed more than 4 MiB: the rest is not scanned")
	case s.ctx.Err() != nil:
		// The budget note is added once at the end.
	default:
		s.incomplete("a git command failed")
	}
}

// readResult is the outcome of reading a file of the scan.
type readResult int

const (
	readOK readResult = iota
	readMissing
	readNotRegular // a directory, symlink (when not followed), FIFO or device
	readChanged    // the file changed while it was read
	readFailed
)

// openRegular opens abs for reading when it is a regular file. follow
// follows a symlink. The file is opened without blocking (a FIFO swapped in
// after the first check does not hang the hook) and checked again after it
// is open, so what is read is the file that was checked.
func openRegular(abs string, follow bool) (*os.File, os.FileInfo, readResult) {
	stat := os.Lstat
	if follow {
		stat = os.Stat
	}
	fi, err := stat(abs)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil, readMissing
	case err != nil:
		return nil, nil, readFailed
	case !fi.Mode().IsRegular():
		return nil, nil, readNotRegular
	}
	f, err := os.OpenFile(abs, os.O_RDONLY|publishOpenFlags, 0)
	if err != nil {
		return nil, nil, readFailed
	}
	open, err := f.Stat()
	if err != nil || !open.Mode().IsRegular() || !os.SameFile(fi, open) {
		f.Close()
		return nil, nil, readChanged
	}
	return f, open, readOK
}

// hashFile returns the first bytes of the regular file abs and its git blob
// hash in the object format of the repository. ok is false for a missing
// file or one that is not regular; a file that changes while it is read is
// noted as incomplete.
func (s *publishScanner) hashFile(abs, format string) (head []byte, sum string, ok bool) {
	f, fi, res := openRegular(abs, false)
	switch res {
	case readOK:
	case readChanged, readFailed:
		s.incomplete("a file could not be read")
		return nil, "", false
	default:
		return nil, "", false
	}
	defer f.Close()
	var h hash.Hash
	if format == "sha256" {
		h = sha256.New()
	} else {
		h = sha1.New()
	}
	fmt.Fprintf(h, "blob %d\x00", fi.Size())
	buf := make([]byte, 64<<10)
	var n int64
	for {
		if s.ctx.Err() != nil {
			return nil, "", false
		}
		k, rerr := f.Read(buf)
		if k > 0 {
			if len(head) < engine.PublishBinaryProbe {
				head = append(head, buf[:min(k, engine.PublishBinaryProbe-len(head))]...)
			}
			h.Write(buf[:k])
			n += int64(k)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			s.incomplete("a file could not be read")
			return nil, "", false
		}
	}
	if n != fi.Size() {
		s.incomplete("a file changed while the scan read it")
		return nil, "", false
	}
	return head, hex.EncodeToString(h.Sum(nil)), true
}

// readFile reads at most publishScanFileCap bytes of the regular file abs.
// truncated is true when the file is longer.
func (s *publishScanner) readFile(abs string, follow bool) (data []byte, truncated bool, res readResult) {
	f, _, res := openRegular(abs, follow)
	if res != readOK {
		return nil, false, res
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, publishScanFileCap+1))
	if err != nil {
		return nil, false, readFailed
	}
	if len(data) > publishScanFileCap {
		return data[:publishScanFileCap], true, readOK
	}
	return data, false, readOK
}

// addedLines returns the lines of now that old does not have, counting
// repeats: a multiset difference, in the order of now.
func addedLines(old, now []byte) []string {
	have := map[string]int{}
	for _, l := range splitLines(old) {
		have[strings.TrimSuffix(l, "\r")]++
	}
	var out []string
	for _, l := range splitLines(now) {
		k := strings.TrimSuffix(l, "\r")
		if have[k] > 0 {
			have[k]--
			continue
		}
		out = append(out, l)
	}
	return out
}

func splitLines(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func splitNUL(b []byte) []string {
	var out []string
	for _, p := range bytes.Split(b, []byte{0}) {
		if len(p) > 0 {
			out = append(out, string(p))
		}
	}
	return out
}

// parseAddedDiffLines returns the added lines of each file in git diff or
// git log -p output (run with -U0 and the a/ and b/ prefixes), and the file
// names in the order they first appear. The hunk headers give the number of
// lines in each hunk, so a content line that starts with "+++" or "diff"
// is read as content.
//
// git prints "Binary files A and B differ" instead of the lines of a file it
// takes as binary, which a gitattributes "-diff" or "binary" also causes
// for a text file. binaries lists those files with the blob id of the new
// content, from the "index" line of output run with --full-index; bad is
// true when such a line could not be read.
func parseAddedDiffLines(out []byte) (files map[string][]string, order []string, binaries []diffBinary, bad bool) {
	files = map[string][]string{}
	cur, blob, merged := "", "", ""
	oldLeft, newLeft := 0, 0
	// parents is the number of parents of a merge commit's combined hunk
	// (git log --cc), and combinedLeft the lines of the result left in it.
	parents, combinedLeft := 0, 0
	for _, line := range strings.Split(string(out), "\n") {
		if combinedLeft > 0 {
			// Each line starts with one column per parent: "+" when the
			// parent lacks the line, "-" when the result lacks it. A line
			// every parent lacks is what the merge commit adds; any other
			// line is in a parent, whose own commit is scanned.
			if strings.HasPrefix(line, `\`) {
				continue
			}
			if len(line) >= parents && strings.Trim(line[:parents], "+- ") == "" {
				marks := line[:parents]
				if strings.Contains(marks, "-") {
					continue
				}
				combinedLeft--
				if cur != "" && !strings.Contains(marks, " ") {
					files[cur] = append(files[cur], line[parents:])
				}
				continue
			}
			combinedLeft = 0
		}
		if oldLeft > 0 || newLeft > 0 {
			switch {
			case strings.HasPrefix(line, "+"):
				newLeft--
				if cur != "" {
					files[cur] = append(files[cur], line[1:])
				}
				continue
			case strings.HasPrefix(line, "-"):
				oldLeft--
				continue
			case strings.HasPrefix(line, " "):
				oldLeft--
				newLeft--
				continue
			case strings.HasPrefix(line, `\`):
				continue
			}
			oldLeft, newLeft = 0, 0
		}
		switch {
		case strings.HasPrefix(line, "diff --git "), strings.HasPrefix(line, "diff --cc "), strings.HasPrefix(line, "diff --combined "):
			cur, blob, merged = "", "", ""
			// A merge commit's header is "diff --cc NAME", and the only
			// place git names a binary file the merge changes.
			n, ok := strings.CutPrefix(line, "diff --cc ")
			if !ok {
				n, ok = strings.CutPrefix(line, "diff --combined ")
			}
			if ok {
				if strings.HasPrefix(n, `"`) {
					merged = diffFileName(`"b/` + n[1:])
				} else {
					merged = diffFileName("b/" + n)
				}
			}
		case line == "Binary files differ":
			// The binary file of a merge commit: the name is in the header
			// and the new blob id in the index line, all zeros when the
			// merge deletes the file.
			switch {
			case merged == "" || !isHexID(blob):
				bad = true
			case strings.Trim(blob, "0") != "":
				binaries = append(binaries, diffBinary{name: merged, blob: blob})
			}
		case strings.HasPrefix(line, "@@@"):
			parents, combinedLeft = combinedHunk(line)
		case strings.HasPrefix(line, "index "):
			if f := strings.Fields(line); len(f) > 1 {
				if _, ids, ok := strings.Cut(f[1], ".."); ok {
					blob = ids
				}
			}
		case strings.HasPrefix(line, "Binary files ") && strings.HasSuffix(line, " differ"):
			name, deleted, ok := binaryDiffName(line)
			switch {
			case !ok || (!deleted && !isHexID(blob)):
				bad = true
			case !deleted:
				binaries = append(binaries, diffBinary{name: name, blob: blob})
			}
		case strings.HasPrefix(line, "+++ "):
			cur = diffFileName(line[4:])
			if cur != "" {
				if _, ok := files[cur]; !ok {
					files[cur] = nil
					order = append(order, cur)
				}
			}
		case strings.HasPrefix(line, "@@ "):
			oldLeft, newLeft = hunkCounts(line)
		case strings.HasPrefix(line, `\`):
		}
	}
	return files, order, binaries, bad
}

// diffBinary is a file git printed as "Binary files ... differ", and the
// blob id of its new content.
type diffBinary struct {
	name, blob string
}

// binaryDiffName reads the new file name of "Binary files A and B differ",
// where A is a/NAME or /dev/null and B is b/NAME or /dev/null (a deleted
// file). With renames off, a changed file has the same NAME on both sides,
// so a NAME that holds " and " is still read. A C-quoted name is unquoted.
func binaryDiffName(line string) (name string, deleted, ok bool) {
	body := strings.TrimSuffix(strings.TrimPrefix(line, "Binary files "), " differ")
	// The old side of a new file is /dev/null, and the old side of any
	// other file starts with a/. A name may itself end in " and /dev/null",
	// so the deleted-file reading comes last.
	if rest, found := strings.CutPrefix(body, "/dev/null and "); found {
		n := diffFileName(rest)
		return n, false, n != ""
	}
	// "a/N and b/N", either side possibly quoted: the halves are equal in
	// length when unquoted, and the second starts with b/ or "b/.
	for i := strings.Index(body, " and "); i >= 0; {
		if n := diffFileName(body[i+5:]); n != "" {
			if old := body[:i]; old == "a/"+n || old == strconv.Quote("a/"+n) {
				return n, false, true
			}
		}
		j := strings.Index(body[i+1:], " and ")
		if j < 0 {
			break
		}
		i += 1 + j
	}
	if strings.HasSuffix(body, " and /dev/null") {
		return "", true, true
	}
	return "", false, false
}

func isHexID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

// diffFileName reads the name of a "+++ " line: "b/NAME", a C-quoted
// "\"b/NAME\"", or /dev/null for a deleted file ("").
func diffFileName(s string) string {
	s = strings.TrimSuffix(s, "\t")
	if strings.HasPrefix(s, `"`) {
		u, err := strconv.Unquote(s)
		if err != nil {
			return ""
		}
		s = u
	}
	if !strings.HasPrefix(s, "b/") {
		return ""
	}
	return s[2:]
}

// hunkCounts reads the old and new line counts of "@@ -a[,b] +c[,d] @@".
func hunkCounts(line string) (int, int) {
	f := strings.Fields(line)
	if len(f) < 3 {
		return 0, 0
	}
	count := func(r string) int {
		_, n, ok := strings.Cut(r[1:], ",")
		if !ok {
			return 1
		}
		v, err := strconv.Atoi(n)
		if err != nil {
			return 0
		}
		return v
	}
	return count(f[1]), count(f[2])
}

// combinedHunk reads the header of a merge commit's combined hunk,
// "@@@ -a[,b] -c[,d] +e[,f] @@@" with one "-" range for each parent: the
// number of parents and the number of lines of the result.
func combinedHunk(line string) (parents, lines int) {
	f := strings.Fields(line)
	if len(f) < 4 || strings.Trim(f[0], "@") != "" {
		return 0, 0
	}
	parents = len(f[0]) - 1
	if parents < 2 || len(f) < parents+2 {
		return 0, 0
	}
	for _, r := range f[1 : parents+1] {
		if !strings.HasPrefix(r, "-") {
			return 0, 0
		}
	}
	r := f[parents+1]
	if !strings.HasPrefix(r, "+") {
		return 0, 0
	}
	_, n, ok := strings.Cut(r[1:], ",")
	if !ok {
		return parents, 1
	}
	v, err := strconv.Atoi(n)
	if err != nil || v < 0 {
		return 0, 0
	}
	return parents, v
}

// errPublishOutputCapped is returned by git when the output passed
// publishScanOutCap.
var errPublishOutputCapped = errors.New("git output over the cap")

// publishGitArgs are the options every git command of the scan starts
// with. They switch off what a repository's own configuration could run or
// change: the fsmonitor hook, hooks, the pager, an external diff program,
// rename detection, quoted file names and submodule recursion. The
// signature check of git log (log.showSignature runs gpg.program) is off too.
var publishGitArgs = []string{
	"--no-pager",
	"-c", "core.fsmonitor=false",
	"-c", "core.hooksPath=/dev/null",
	"-c", "core.pager=cat",
	"-c", "diff.external=",
	"-c", "diff.renames=false",
	"-c", "core.quotePath=false",
	"-c", "submodule.recurse=false",
	"-c", "log.showSignature=false",
}

// publishGitEnv is the environment of git: PATH and HOME of the hook, and
// settings that keep git from reading the system and user configuration,
// taking locks, prompting, or fetching missing objects. No GIT_* variable
// of the hook's own environment reaches it.
func publishGitEnv() []string {
	env := []string{
		"LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=true",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_PAGER=cat",
	}
	for _, k := range []string{"PATH", "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "SystemRoot"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// publishGitEnvUserConfig is publishGitEnv with the system and user
// configuration read: git config --get alias.NAME must see the aliases
// the user defined there.
func publishGitEnvUserConfig() []string {
	var env []string
	for _, e := range publishGitEnv() {
		if !strings.HasPrefix(e, "GIT_CONFIG_NOSYSTEM=") && !strings.HasPrefix(e, "GIT_CONFIG_GLOBAL=") {
			env = append(env, e)
		}
	}
	for _, k := range []string{"XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// git runs one git read command in dir within the scan budget and returns
// its standard output. Standard input is the null device (exec.Cmd with a
// nil Stdin). On the budget's end the whole process group is killed
// (publishScanProcessGroup). Output past publishScanOutCap ends the command
// with errPublishOutputCapped.
func (s *publishScanner) git(dir string, args ...string) ([]byte, error) {
	return s.gitOut(dir, publishScanOutCap, args...)
}

// gitOut is git with an output cap of limit bytes.
func (s *publishScanner) gitOut(dir string, limit int, args ...string) ([]byte, error) {
	if s.ctx.Err() != nil {
		return nil, s.ctx.Err()
	}
	if s.gitPath == "" {
		p, err := exec.LookPath("git")
		if err != nil {
			// Not a limit: nothing the command publishes was read.
			s.incompleteCommand("git is not on PATH: the content is not scanned")
			return nil, err
		}
		s.gitPath = p
	}
	full := append(append(append([]string{}, publishGitArgs...), "-C", dir), args...)
	cmd := exec.CommandContext(s.ctx, s.gitPath, full...)
	cmd.Env = publishGitEnv()
	if s.userConfig {
		cmd.Env = publishGitEnvUserConfig()
	}
	stdout := &cappedWriter{max: limit}
	stderr := &cappedWriter{max: 16 << 10}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	// After git exits, its output is read for as long as the budget
	// allows. A fixed short wait failed a git that had succeeded when the
	// machine was busy (exec.ErrWaitDelay).
	cmd.WaitDelay = 50 * time.Millisecond
	if deadline, ok := s.ctx.Deadline(); ok {
		cmd.WaitDelay = max(time.Until(deadline), cmd.WaitDelay)
	}
	publishScanProcessGroup(cmd)
	// Past the cap nothing more is read, so git is ended at once: a program
	// that keeps running would hold the scan until the budget ends.
	stdout.onCap = func() {
		if cmd.Process != nil && cmd.Cancel != nil {
			_ = cmd.Cancel()
		}
	}
	err := cmd.Run()
	if stdout.capped {
		return stdout.buf.Bytes(), errPublishOutputCapped
	}
	if err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.buf.String()))
	}
	return stdout.buf.Bytes(), nil
}

// cappedWriter keeps at most max bytes and then fails, which ends the copy
// from the process.
type cappedWriter struct {
	buf    bytes.Buffer
	max    int
	capped bool
	onCap  func() // called once, when the cap is passed
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); len(p) > room {
		w.buf.Write(p[:max(room, 0)])
		if !w.capped && w.onCap != nil {
			w.onCap()
		}
		w.capped = true
		return 0, errPublishOutputCapped
	}
	return w.buf.Write(p)
}

// publishScanReason is the line the hook adds to the reason of a deny by
// publishScanRuleID: the files and rules, never the keys.
func publishScanReason(v *publishScanVerdict) string {
	var parts []string
	for _, f := range v.Findings {
		parts = append(parts, fmt.Sprintf("%s (%s)", f.File, f.Rule))
	}
	return "Keys in a provider format were found in the content this command publishes: " + strings.Join(parts, ", ")
}

// publishScanRuleMatched reports whether the rule that denies a found key
// matched in result.
func publishScanRuleMatched(result *domain.EvaluationResult) bool {
	if result == nil {
		return false
	}
	for _, list := range [][]domain.RuleResult{result.AppliedRuleResults, result.RuleResults} {
		for _, r := range list {
			if r.Matched && r.RuleID == publishScanRuleID {
				return true
			}
		}
	}
	return false
}
