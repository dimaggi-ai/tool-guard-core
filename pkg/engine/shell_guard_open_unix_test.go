//go:build unix

package engine

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Review round 3, resource item: guardPushBranch read the repository's .git,
// HEAD, commondir and config files with os.ReadFile. A FIFO there blocked the
// check until the hook's budget ran out, and a link to /dev/zero read without
// end. Such a file is not read now, and the push branch counts as unknown.
func TestGuardPushBranchSkipsUnsafeGitFiles(t *testing.T) {
	plain := "[core]\n\tbare = false\n[branch \"feat/x\"]\n\tremote = origin\n\tmerge = refs/heads/feat/x\n"
	type setup func(t *testing.T, root, git string)
	fifo := func(name string) setup {
		return func(t *testing.T, root, git string) {
			p := filepath.Join(git, name)
			if name == ".git" {
				p = filepath.Join(root, ".git")
			}
			_ = os.Remove(p)
			if err := syscall.Mkfifo(p, 0o644); err != nil {
				t.Skipf("mkfifo: %v", err)
			}
		}
	}
	zero := func(name string) setup {
		return func(t *testing.T, root, git string) {
			p := filepath.Join(git, name)
			_ = os.Remove(p)
			if err := os.Symlink("/dev/zero", p); err != nil {
				t.Skipf("symlink: %v", err)
			}
		}
	}
	huge := func(name string) setup {
		return func(t *testing.T, root, git string) {
			f, err := os.Create(filepath.Join(git, name))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err := f.Truncate(guardGitFileCap + 1); err != nil {
				t.Fatal(err)
			}
		}
	}
	cases := map[string]setup{
		"HEAD fifo":        fifo("HEAD"),
		"config fifo":      fifo("config"),
		"commondir fifo":   fifo("commondir"),
		".git file fifo":   fifo(".git"),
		"HEAD /dev/zero":   zero("HEAD"),
		"config /dev/zero": zero("config"),
		"config too large": huge("config"),
	}
	repo := func(t *testing.T, s setup) string {
		root := t.TempDir()
		git := filepath.Join(root, ".git")
		if err := os.MkdirAll(git, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, text := range map[string]string{"HEAD": "ref: refs/heads/feat/x\n", "config": plain} {
			if err := os.WriteFile(filepath.Join(git, name), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if s != nil {
			s(t, root, git)
		}
		return root
	}
	// The user's own git configuration must not change the result.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	// The plain repository: the branch is read and the push allowed.
	if got, reason := ClassifyGuardCommand("git push", repo(t, nil)); got != "allow" {
		t.Fatalf("plain repository: got %s (%s), want allow", got, reason)
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			git := filepath.Join(root, ".git")
			if name == ".git file fifo" {
				s(t, root, git)
			} else {
				root = repo(t, s)
			}
			done := make(chan string, 1)
			go func() {
				got, _ := ClassifyGuardCommand("git push", root)
				done <- got
			}()
			select {
			case got := <-done:
				if got == "allow" {
					t.Errorf("got allow, want the push branch read as unknown")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the check did not end in 5s")
			}
		})
	}
}
