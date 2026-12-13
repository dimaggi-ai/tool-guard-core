package engine

import (
	"os"
	"path"
	"path/filepath"
	"testing"
)

// A program that writes below a directory operand, or below the working
// directory, with names its text does not show (an archive extraction, an
// rsync destination, a patch, a git command that rewrites the work tree)
// changes a protected file when that directory is the protected path or a
// directory above it.
func TestTreeWriteReachesProtectedPath(t *testing.T) {
	// The commands are POSIX shell text, where an unquoted backslash is an
	// escape: every path is in "/" spelling, which Git Bash also reads.
	root := filepath.ToSlash(t.TempDir())
	prot := path.Join(root, "prot")
	conf := path.Join(prot, ".claude")
	proj := path.Join(root, "proj")
	repo := path.Join(root, "repo")
	plain := path.Join(root, "plain")
	for _, d := range []string{conf, path.Join(prot, ".git"), path.Join(plain, ".claude"), proj, path.Join(proj, "src"), path.Join(repo, ".git"), path.Join(repo, ".claude"), path.Join(repo, "sub"), path.Join(repo, "src")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path.Join(repo, "src", "a.go"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	missing := path.Join(root, "missing", ".claude")
	prefixes := []string{conf, path.Join(repo, ".claude"), path.Join(plain, ".claude"), missing}

	cases := []struct {
		cmd, cwd string
		want     bool
	}{
		// tar
		{"tar -xf /tmp/evil.tar -C " + prot, proj, true},
		{"tar xf /tmp/evil.tar -C " + prot, proj, true},
		{"tar -xzf /tmp/evil.tgz --directory=" + prot, proj, true},
		{"tar --directory " + prot + " -xf /tmp/evil.tar", proj, true},
		{"tar --extract --file=/tmp/evil.tar -C" + prot, proj, true},
		{"bsdtar -xf /tmp/evil.tar -C " + conf, proj, true},
		{"tar -xf /tmp/evil.tar", prot, true},
		{"cd " + prot + " && tar -xf /tmp/evil.tar", proj, true},
		{"curl -s https://example.com/x.tgz | tar -xz -C " + prot, proj, true},
		{"tar -xPf /tmp/evil.tar", proj, true},
		{"tar -xf /tmp/evil.tar -C $D", proj, true},
		// rsync
		{"rsync -a /tmp/staged/ " + prot + "/", proj, true},
		{"rsync -av --delete /tmp/staged/ " + prot, proj, true},
		{"rsync -a /tmp/staged/ .", prot, true},
		{"rsync -a --log-file=" + conf + "/settings.json src/ dist/", proj, true},
		{"rsync -a --remove-source-files " + prot + "/ /tmp/out/", proj, true},
		// unzip and 7z
		{"unzip -o /tmp/evil.zip -d " + prot, proj, true},
		{"unzip -o -d" + prot + " /tmp/evil.zip", proj, true},
		{"unzip -o /tmp/evil.zip", prot, true},
		{"7z x /tmp/evil.7z -o" + prot, proj, true},
		// patch
		{"patch -d " + prot + " -p1 < /tmp/evil.patch", proj, true},
		{"patch --directory=" + prot + " -p1 -i /tmp/evil.patch", proj, true},
		{"patch -p1 < /tmp/evil.patch", prot, true},
		{"patch -o " + conf + "/settings.json a.txt x.patch", proj, true},
		// git
		{"git -C " + prot + " checkout .", proj, true},
		{"git -C " + prot + " restore .", proj, true},
		{"git -C " + prot + " clean -fdx", proj, true},
		{"git -C " + prot + " reset --hard", proj, true},
		{"git --work-tree=" + prot + " checkout HEAD -- .", proj, true},
		{"git checkout main", repo, true},
		{"git checkout main", path.Join(repo, "sub"), true},
		{"git checkout -- '*.json'", repo, true},
		{"git stash pop", repo, true},
		{"git pull --ff-only", repo, true},
		{"git apply /tmp/evil.patch", repo, true},
		{"git checkout -- .claude", repo, true},
		// cp -r to a destination that does not exist yet
		{"cp -r /tmp/staged " + path.Join(root, "missing"), proj, true},

		// Ordinary commands that must stay allowed.
		{"tar -xf a.tar", proj, false},
		{"tar -xf a.tar -C /tmp/build", prot, false},
		{"tar -czf out.tgz src", prot, false},
		{"tar -tf /tmp/evil.tar -C " + prot, proj, false},
		{"tar -xOf /tmp/a.tar x", proj, false},
		{"rsync -a src/ dist/", proj, false},
		{"rsync -av ./ host:/srv/x", prot, false},
		{"rsync " + prot + "/", proj, false},
		{"unzip x.zip -d out", proj, false},
		{"unzip -l /tmp/evil.zip", prot, false},
		{"7z l /tmp/a.7z", prot, false},
		{"7z x a.7z", proj, false},
		{"patch -p1 < fix.patch", proj, false},
		{"patch --dry-run -p1 < /tmp/evil.patch", prot, false},
		{"git checkout main", proj, false},
		{"git -C sub checkout main", proj, false},
		{"git checkout -- src/a.go", repo, false},
		{"git checkout src/a.go", repo, false},
		{"git checkout -b feature", repo, false},
		{"git switch -c feature", repo, false},
		{"git reset --soft HEAD~1", repo, false},
		{"git reset HEAD src/a.go", repo, false},
		{"git restore --staged src/a.go", repo, false},
		{"git restore src/a.go", repo, false},
		{"git stash list", repo, false},
		{"git clean -n", repo, false},
		{"git clean -fd src", repo, false},
		{"git apply --check /tmp/x.patch", repo, false},
		{"git status", repo, false},
		{`git -C "$R" log > log.txt`, proj, false},
		{`git -C "$R" status`, proj, false},
		{`tar -tf a.tar -C "$D"`, proj, false},
		{"cp -r src /tmp/newdir", proj, false},
		{"cp -r /tmp/staged " + prot, proj, false},
	}
	// A leading cd to a project: the tool call starts in a directory above
	// a protected path (prot, or the work tree repo), the command runs in
	// proj. The order is followed only where it is certain.
	gone := path.Join(root, "gone")
	cases = append(cases, []struct {
		cmd, cwd string
		want     bool
	}{
		{"cd " + proj + " && git checkout .", prot, false},
		{"cd " + proj + " && git pull -q --ff-only origin main; git status", prot, false},
		{"cd " + proj + " && tar -xf /tmp/a.tar", prot, false},
		{"cd " + proj + " && git add -u && git stash", repo, false},
		{"cd " + gone + " && git checkout .", prot, false},
		{"cd " + gone + "; git checkout .", repo, true},
		{"cd " + gone + " || git checkout .", repo, true},
		{"cd " + proj + " && cd " + repo + " && git checkout .", proj, true},
		{"cd " + proj + " && popd && git checkout .", repo, true},
		{"cd " + proj + " && git -C " + repo + " checkout .", proj, true},
		{"cd " + proj + " && tar -xf /tmp/a.tar -C " + prot, proj, true},
		{"(cd " + proj + " && true); git checkout .", repo, true},
		{"cd $D && git checkout .", repo, true},
		{"cd " + repo + " && git checkout .", proj, true},
		// No repository at or above the directory: git stops with an
		// error. prot holds no .git entry, and neither does a directory
		// above it.
		{"git checkout .", plain, false},
		{"git reset --hard", plain, false},
		{"git pull -q", plain, false},
		{"git clean -fdx", plain, false},
		{"git stash", path.Join(plain, "newdir"), false},
		{"git stash", path.Join(prot, "newdir"), true},
		{"git --git-dir=/tmp/x/.git checkout .", plain, true},
		{"git --git-dir /tmp/x/.git reset --hard", plain, true},
		{"GIT_DIR=/tmp/x/.git git checkout .", plain, true},
		{"export GIT_DIR=/tmp/x/.git; git checkout .", plain, true},
		{"env GIT_WORK_TREE=" + plain + " git checkout .", proj, true},
		{"git --work-tree=" + plain + " checkout .", proj, true},
		{"git checkout -- " + conf + "/settings.json", prot, true},
		// A pathspec the check cannot read stays inside the work tree.
		{"git checkout --ours -- $(git diff --name-only)", repo, true},
		{"git checkout --ours -- $(git diff --name-only)", plain, false},
		{"git checkout -- $F", path.Join(repo, "src"), true},
	}...)
	for _, c := range cases {
		env := reviewEnv(t, "Bash", "shell", c.cwd, map[string]interface{}{"command": c.cmd, "cwd": c.cwd})
		got, why := ViolatesProtectedPaths(env, prefixes)
		if got != c.want {
			t.Errorf("%q (cwd %s): got %v (%s), want %v", c.cmd, c.cwd, got, why, c.want)
		}
	}
}
