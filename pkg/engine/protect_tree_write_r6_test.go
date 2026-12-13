package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Round 6: tree-write shapes that reached a protected path through a
// directory the check did not follow (a leading cd that does not apply, a
// wrapper that changes directory, find -exec, a link, a git alias or an
// unknown subcommand), and an extraction to standard output that writes
// nothing.
func TestTreeWriteR6Protect(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell paths and symbolic links")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	conf := filepath.Join(home, ".claude")
	proj := filepath.Join(root, "proj")
	repo := filepath.Join(root, "repo")
	src := filepath.Join(repo, "src")
	other := filepath.Join(root, "other")
	for _, d := range []string{conf, proj, filepath.Join(repo, ".git"), filepath.Join(repo, ".claude"), src, filepath.Join(other, "share")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(src, "a.go"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "README.md"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	srclink := filepath.Join(root, "srclink")
	if err := os.Symlink(src, srclink); err != nil {
		t.Fatal(err)
	}
	prefixes := []string{conf, filepath.Join(repo, ".claude")}

	type row struct {
		cmd, cwd string
		want     bool
	}
	cases := []row{
		// R6-protect-01: a cd in a pipeline or in the background does not
		// change the directory of the next command.
		{"cd " + other + " | git reset --hard", repo, true},
		{"cd " + other + " |& git reset --hard", repo, true},
		{"cd " + other + " & git reset --hard", repo, true},
		{"cd " + other + " && true & git reset --hard", repo, true},
		{"cd " + other + " && git checkout .", repo, false},
		{"cd " + other + " && git log | head", repo, false},
		{"cd " + other + " && git status && git stash", repo, false},
		// R6-protect-02: a later cd the check cannot see.
		{"cd " + other + ` && eval "cd ` + repo + `" && git reset --hard`, proj, true},
		{"cd " + other + " && pushd " + repo + " && git reset --hard", proj, true},
		{"cd " + other + " && alias c=cd\nc " + repo + " && git reset --hard", proj, true},
		{"cd " + other + " && $C " + repo + " && git reset --hard", proj, true},
		{"cd " + other + ` && echo "cd done" && git checkout .`, repo, true},
		{"cd " + other + " && make && git checkout .", repo, false},
		{"cd " + other + " || exit 1; git checkout .", repo, false},
		// R6-protect-04: env -C and sudo -D run the program in a directory.
		{"cd " + other + " && env -C " + repo + " git reset --hard", proj, true},
		{"env -C " + src + " git reset --hard", proj, true},
		{"env --chdir=" + home + " tar xf /x.tar", proj, true},
		{"sudo -D " + repo + " git reset --hard", proj, true},
		{`env -C "$D" git reset --hard`, proj, true},
		{"env -C " + other + " tar xf /x.tar", proj, false},
		{"env -C " + proj + " git checkout .", repo, false},
		{`env -C "$D" git log`, proj, false},
		{`env -C "$D" tar xf /x.tar`, proj, true},
		{`env -C "$D" tar tf /x.tar`, proj, false},
		{"sudo -R " + other + " git reset --hard", proj, true},
		{"sudo --chroot=" + other + " tar xf /x.tar", proj, true},
		{"sudo -R " + other + " tar tf /x.tar", proj, false},
		// R6-protect-05: find -exec and -execdir run a tree writer.
		{`find . -maxdepth 0 -exec git reset --hard \;`, src, true},
		{"find " + src + ` -maxdepth 0 -execdir git reset --hard \;`, proj, true},
		{`find /x.tar -exec tar xf {} \;`, home, true},
		{`find . -name a.tar -exec tar -xf {} -C ` + home + ` \;`, proj, true},
		{`find "$D" -execdir git reset --hard \;`, proj, true},
		{`find "$D" -name a.tar -exec tar xf {} -C {} \;`, proj, true},
		{"find -L " + root + ` -name a.tar -execdir tar xf {} \;`, proj, true},
		{`find . -name '*.go' -exec gofmt -l {} +`, repo, false},
		{`find "$D" -name '*.tar' -exec tar tf {} \;`, proj, false},
		{`find /x -name '*.tar' -exec tar tf {} \;`, home, false},
		{`find . -maxdepth 0 -exec git log -1 \;`, repo, false},
		// R6-protect-06: git finds the work tree from the real directory.
		{"git -C " + srclink + " reset --hard", proj, true},
		{"cd " + srclink + " && git reset --hard", proj, true},
		{"git reset --hard", srclink, true},
		{"git -C " + srclink + " checkout -- a.go", proj, false},
		// R6-protect-07: a relative pathspec under --work-tree.
		{"git --work-tree=" + home + " --git-dir=/x checkout -f .", other, true},
		{"git --work-tree=" + home + " --git-dir=/x checkout HEAD -- .claude", other, true},
		{"git --work-tree=" + home + " --git-dir=/x restore .claude/settings.json", other, true},
		{"git --work-tree=" + proj + " --git-dir=/x checkout HEAD -- README.md", other, false},
		{"git --work-tree=" + proj + " --git-dir=/x restore .", other, false},
		// R6-protect-08: git clean with -e in a cluster of short options.
		{"git clean -fde node_modules", repo, true},
		{"git clean -fdenode_modules", repo, true},
		{"git clean -fd -e x .claude", repo, true},
		{"git clean -fdx --exclude node_modules", repo, true},
		{"git clean -n -e x", repo, false},
		{"git clean -nd", repo, false},
		{"git clean -fd --exclude=x src", repo, false},
		{"git clean -fde x src", repo, false},
		{"git clean -fd -- .claude", repo, true},
		{"git clean --dry-run -d", repo, false},
		// R6-protect-09: a subcommand the check cannot read.
		{"git $SUB --hard", repo, true},
		{`git "$(echo reset)" --hard`, repo, true},
		{"git $SUB --hard", proj, false},
		{"git log $REV", repo, false},
		// R6-protect-10: -c alias.NAME, a setting name the check cannot
		// read, and core.worktree.
		{"git -c alias.co=checkout co .", repo, true},
		{"git --config-env=alias.co=CO co .", repo, true},
		{`git -c "$K=1" co .`, repo, true},
		{"git -c core.worktree=" + home + " --git-dir=/x checkout -f .", other, true},
		{"git -c core.worktree=.. reset --hard", src, true},
		{`git -c "core.worktree=$W" --git-dir=/x checkout -f .`, other, true},
		{"git -c user.name=x commit -m y", proj, false},
		{`git -c "user.email=$E" commit -m y`, repo, false},
		{"git -c alias.st=status st", proj, false},
		// A setting the check cannot read does not make a command that
		// writes no work tree, and that no alias can replace, a tree write
		// (git -c "$H" fetch with an http.extraheader).
		{`git -c "$H" fetch origin`, repo, false},
		{`git -c "$H" log -1`, repo, false},
		{"git -c alias.co=checkout fetch", repo, false},
		{`git -c "$H" pull origin main`, repo, true},
		{`git -c "$H" whatchanged`, repo, true},
		// R6-protect-11: more subcommands that rewrite the work tree.
		{"git bisect start HEAD HEAD~5", repo, true},
		{"git sparse-checkout set src", repo, true},
		{"git read-tree -u -m HEAD", repo, true},
		{"git checkout-index -a -f", repo, true},
		{"git submodule update --init", repo, true},
		{"git lfs pull", repo, true},
		{"git mergetool", repo, true},
		{"git filter-branch --tree-filter true HEAD", repo, true},
		{"git bisect log", repo, false},
		{"git sparse-checkout list", repo, false},
		{"git read-tree HEAD", repo, false},
		{"git checkout-index -f -- src/a.go", repo, false},
		{"git submodule status", repo, false},
		{"git lfs ls-files", repo, false},
		{"git bisect start", proj, false},
		// R6-protect-12: tar -O writes the members to standard output.
		{"tar -xOf /x.tar a.txt", home, false},
		{"tar xOf /x.tar a.txt", home, false},
		{"tar -x --to-stdout -f /x.tar a.txt", home, false},
		{"tar -xf /x.tar", home, true},
		{"tar -x --to-command=cat -f /x.tar", home, true},
		{"tar -xOf /x.tar -C " + home + " -P", proj, false},
	}
	// R6-protect-03: a cd to a directory that cannot be entered fails, so
	// the command after ";" or "||" runs in the first directory.
	if os.Geteuid() != 0 {
		locked := filepath.Join(root, "locked")
		if err := os.Mkdir(locked, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(locked, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
		cases = append(cases, []row{
			{"cd " + locked + "; git reset --hard", repo, true},
			{"cd " + locked + " || git reset --hard", repo, true},
			{"cd " + locked + "\ngit checkout .", repo, true},
			{"cd " + locked + " && git reset --hard", repo, false},
			{"cd " + other + "; git reset --hard", repo, false},
		}...)
	}
	for _, c := range cases {
		env := reviewEnv(t, "Bash", "shell", c.cwd, map[string]interface{}{"command": c.cmd, "cwd": c.cwd})
		got, why := ViolatesProtectedPaths(env, prefixes)
		if got != c.want {
			t.Errorf("%q (cwd %s): got %v (%s), want %v", c.cmd, c.cwd, got, why, c.want)
		}
	}
}
