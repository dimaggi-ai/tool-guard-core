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
	publishScanLineCap     = 4 << 10   // a longer line is not scanned
	publishScanOutCap      = 4 << 20   // bytes read from one git command
	publishScanMaxFindings = 20
	publishScanMaxCommits  = 50
)

// publishScanVerdict is the value of parameters.publish_scan.
type publishScanVerdict struct {
	Status   string                  `json:"status"`
	Findings []engine.PublishFinding `json:"findings"`
	Note     string                  `json:"note,omitempty"`
}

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
		dir, dirNote := publishWorkDir(params, harnessCwd)
		verdict = scanPublishContent(publishCommands(params), dir, dirNote)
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

// publishWorkDir returns the directory the command runs in: a working
// directory in the tool input, placed under the harness directory when
// relative, else the harness directory. note is set when no such directory
// is known.
func publishWorkDir(params map[string]json.RawMessage, harnessCwd string) (dir, note string) {
	var dirs []string
	for k, v := range params {
		switch normParamName(k) {
		case "cwd", "workdir", "workingdir", "workingdirectory":
			var s string
			if json.Unmarshal(v, &s) == nil && s != "" && !containsString(dirs, s) {
				dirs = append(dirs, s)
			}
		}
	}
	switch {
	case len(dirs) > 1:
		return "", "the call names more than one working directory"
	case len(dirs) == 1 && filepath.IsAbs(dirs[0]):
		return filepath.Clean(dirs[0]), ""
	case len(dirs) == 1 && filepath.IsAbs(harnessCwd):
		return filepath.Join(harnessCwd, dirs[0]), ""
	case len(dirs) == 0 && filepath.IsAbs(harnessCwd):
		return filepath.Clean(harnessCwd), ""
	}
	return "", "the harness reported no working directory"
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
	if dirNote != "" {
		s.incomplete(dirNote)
	} else {
		for _, st := range steps {
			if ctx.Err() != nil {
				break
			}
			s.step(dir, st)
		}
	}
	if ctx.Err() != nil {
		s.incomplete(fmt.Sprintf("the scan did not end in %s", publishScanBudget))
	}
	return s.verdict()
}

// publishScanner holds the state of one scan.
type publishScanner struct {
	ctx         context.Context
	gitPath     string
	notes       []string
	findings    []engine.PublishFinding
	seenFinding map[engine.PublishFinding]bool
	files       int
	bytes       int
	checked     bool // a repository or a file was read
	notRepo     bool // a git command ran outside a work tree
	repos       map[string]*publishRepo
	seenFile    map[string]bool
}

// publishRepo is a work tree, read once per directory.
type publishRepo struct {
	top    string
	format string // object format: sha1 or sha256
}

func (s *publishScanner) incomplete(note string) {
	if !containsString(s.notes, note) {
		s.notes = append(s.notes, note)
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
		v.Status, v.Note = "incomplete", note
	case s.notRepo && !s.checked:
		v.Status, v.Note = "skipped", "not a git repository"
	default:
		v.Status = "clean"
	}
	return v
}

// step scans the content of one git or gh command.
func (s *publishScanner) step(base string, st engine.PublishStep) {
	dir, ok := s.stepDir(base, st)
	if !ok {
		return
	}
	for _, u := range st.Unread {
		s.incomplete(u + " is not scanned")
	}
	if st.Kind == "gh" {
		for _, f := range st.Files {
			s.scanNamedFile(dir, f)
		}
		return
	}
	repo := s.repo(dir)
	if repo == nil {
		return
	}
	switch st.Kind {
	case "git-add":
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
		switch {
		case st.All:
			s.tracked(repo, dir, []string{":/"})
		case len(st.Paths) > 0:
			s.tracked(repo, dir, st.Paths)
		}
		s.staged(dir)
	case "git-push":
		s.pushed(dir, st.Revs)
	}
}

// stepDir places the step's directories (cd, git -C) under base.
func (s *publishScanner) stepDir(base string, st engine.PublishStep) (string, bool) {
	if st.DirUnknown {
		s.incomplete("the command changes directory in a way its text does not show (a variable, pushd, a subshell, --git-dir or GIT_* variables)")
		return "", false
	}
	dir := base
	for _, d := range st.Dirs {
		p, ok := publishExpandHome(d)
		if !ok {
			s.incomplete("the home directory is unknown")
			return "", false
		}
		if filepath.IsAbs(p) {
			dir = filepath.Clean(p)
		} else {
			dir = filepath.Join(dir, p)
		}
	}
	return dir, true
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
			continue
		}
		head, sum, ok := s.hashFile(abs, repo.format)
		if !ok || sum == sha {
			continue // missing, not a regular file, or unchanged
		}
		s.seenFile[abs] = true
		if engine.PublishSkip(rel, head) {
			continue // a binary file with an image, font or program name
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
	out, err := s.git(dir, "diff", "--cached", "-U0", "--full-index", "--no-ext-diff", "--no-textconv", "--no-renames", "--no-color",
		"--no-relative", "--src-prefix=a/", "--dst-prefix=b/")
	if err != nil {
		s.gitFailed(err)
		return
	}
	s.scanDiff(dir, out)
}

// pushed scans the lines added by the commits `git push` would send: the
// commits of HEAD and of the named refs that no remote-tracking ref holds,
// at most the newest publishScanMaxCommits.
func (s *publishScanner) pushed(dir string, revs []string) {
	var refs []string
	if _, err := s.git(dir, "rev-parse", "--verify", "-q", "HEAD"); err == nil {
		refs = append(refs, "HEAD")
	}
	for _, r := range revs {
		if r != "" && !strings.HasPrefix(r, "-") && !containsString(refs, r) {
			refs = append(refs, r)
		}
	}
	if len(refs) == 0 {
		return // no commit yet
	}
	remotes, err := s.git(dir, "for-each-ref", "--count=1", "refs/remotes")
	if err != nil {
		s.gitFailed(err)
		return
	}
	set := refs
	if len(bytes.TrimSpace(remotes)) > 0 {
		set = append(append([]string{}, refs...), "--not", "--remotes")
	}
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
		s.incomplete(fmt.Sprintf("more than %d commits to push: the newest %d are scanned", publishScanMaxCommits, publishScanMaxCommits))
	}
	if n == 0 {
		return
	}
	// --cc prints, for a merge commit, the lines that differ from every
	// parent: what the merge itself adds. Plain -p prints nothing for it.
	out, err := s.git(dir, append(append([]string{"log", "-p", "--cc", "-n", strconv.Itoa(publishScanMaxCommits), "-U0",
		"--full-index", "--no-ext-diff", "--no-textconv", "--no-renames", "--no-color", "--no-relative",
		"--src-prefix=a/", "--dst-prefix=b/", "--format=commit %H"}, set...), "--")...)
	if err != nil {
		s.gitFailed(err)
		return
	}
	s.scanDiff(dir, out)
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
		abs = filepath.Join(dir, p)
	}
	abs = filepath.Clean(abs)
	if s.seenFile[abs] {
		return
	}
	s.seenFile[abs] = true
	display := filepath.ToSlash(filepath.Clean(name))
	if engine.PublishSkip(display, nil) {
		return
	}
	s.checked = true
	// gh reads the file a symlink points to, so the link is followed.
	data, truncated, res := s.readFile(abs, true)
	switch res {
	case readOK:
		s.scanLines(display, splitLines(data), truncated, data)
	case readMissing:
		// The command fails on a missing file.
	case readNotRegular:
		s.incomplete("a file the command names is not a regular file")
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
		if engine.PublishSkip(name, nil) {
			continue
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
	if len(lines) == 0 || engine.PublishSkip(display, head) {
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
	for _, l := range lines {
		if len(l) > publishScanLineCap {
			s.incomplete("lines longer than 4 KiB are not scanned")
			continue
		}
		if b.Len()+len(l)+1 > limit {
			if limit < publishScanFileCap {
				s.incomplete("more than 1 MiB of content: the rest is not scanned")
			} else {
				truncated = true
			}
			break
		}
		b.WriteString(l)
		b.WriteByte('\n')
	}
	if truncated {
		s.incomplete("a file over 256 KiB is scanned in part")
	}
	s.bytes += b.Len()
	s.checked = true
	found, _ := engine.ScanPublishFile(display, b.String())
	s.addFindings(found)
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
	for _, k := range []string{"PATH", "HOME"} {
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
			s.incomplete("git is not on PATH")
			return nil, err
		}
		s.gitPath = p
	}
	full := append(append(append([]string{}, publishGitArgs...), "-C", dir), args...)
	cmd := exec.CommandContext(s.ctx, s.gitPath, full...)
	cmd.Env = publishGitEnv()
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
