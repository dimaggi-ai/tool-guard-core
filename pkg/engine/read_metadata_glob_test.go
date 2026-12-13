package engine

import (
	"os"
	"path/filepath"
	"testing"
)

// TestMetadataGlobRead (R7): in a home that holds credential stores, a bare
// glob given to echo, printf, ls, du or stat is not a read of them, while
// a content reader, a recursive listing, an option that reads a file, a
// pipe into a reader and a literal name still are.
func TestMetadataGlobRead(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, d := range []string{".ssh", ".aws", "proj/.ssh", "work"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".netrc"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	prefixes := expandPrefixes([]string{"~/.ssh", "~/.aws", "~/.netrc", "/**/.ssh"})
	dirs := []string{home}
	cases := []struct {
		cmd  string
		want bool // denied
	}{
		{"echo '*'", false},
		{"echo '*/*'", false},
		{"echo *", false},
		{"printf '%s ' *", false},
		{"ls *", false},
		{"ls -la *", false},
		{"ls -d */*", false},
		{"ls --color=auto -d ./*", false},
		{"stat *", false},
		{"stat -c %s *", false},
		{"du -sh *", false},
		{"du -sh */*", false},
		{"du -d 1 -h *", false},
		{"du -sh * | sort -hr | head -20", false},
		{"ls -d */* | wc -l", false},
		{"ls work", false},

		{"grep -rn foo *", true},
		{"cat */*", true},
		{"wc -l *", true},
		{"tar cf /tmp/a.tar *", true},
		{"rsync -a * /tmp/dst", true},
		{"ls -R *", true},
		{"ls --recursive *", true},
		{"ls --rec *", true},
		{"du -a *", true},
		{"du --files0-from=*", true},
		{"du --fil=*", true},
		{"du -X * .", true},
		{"du --exclude-from=*", true},
		{"echo * | xargs cat", true},
		{"printf '%s ' */* | xargs head", true},
		{"cat $(echo *)", true},
		{"echo *(e:'cat $REPLY':)", true},
		{"printf -v PATH /tmp/x; ls *", true},
		{"shopt -s dotglob; ls *", true},
		{"ls .*", true},
		{"ls .s*", true},
		{"ls ~/.ssh", true},
		{"ls * ~/.ssh", true},
		{"stat ~/.aws/credentials", true},
		{"echo ~/.netrc", true},
		{"du -sh * | sort --files0-from=~/.netrc", true},
		{"du -sh * | sort -o x", true},
		{"du -sh * | head ~/.netrc", true},
		{"ls * > /tmp/o", true},
		// R7 review 2: a value after a value, option words of a
		// program whose operands were all globs, and a # comment.
		{"stat -c -c ~/.ssh/id_rsa * --printf=%s", true},
		{"stat -c '*' ~/.aws/credentials", true},
		{"stat -c %s *", false},
		{"stat -c '*' *", true}, // a value is kept, and a glob value counts
		{"ls --color=~/.ssh/id_rsa *", true},
		{"du --max-depth=.netrc *", true},
		{"du -hd 1 *", false},
		{"echo * # ; cat ~/.netrc", true},
		{"FOO=1 ls *", true},
	}
	for _, c := range cases {
		got := namesProtectedRead(c.cmd, prefixes, dirs) || recursiveShellReachesDenied(c.cmd, prefixes, dirs)
		if got != c.want {
			t.Errorf("%q: denied = %v, want %v", c.cmd, got, c.want)
		}
	}

	// R8: a number word after a filter can be a file
	// (sort 5 reads ./5), and a bare glob can match a link to a credential
	// store (lnk -> ~/.ssh), which ls, du and stat then show the inside of.
	key := filepath.Join(home, ".ssh", "id_rsa")
	if err := os.WriteFile(key, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	digit := t.TempDir()
	if err := os.Symlink(key, filepath.Join(digit, "5")); err != nil {
		t.Fatal(err)
	}
	linked := t.TempDir()
	if err := os.Symlink(filepath.Join(home, ".ssh"), filepath.Join(linked, "lnk")); err != nil {
		t.Fatal(err)
	}
	deeper := t.TempDir()
	if err := os.MkdirAll(filepath.Join(deeper, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".aws"), filepath.Join(deeper, "a", "lnk")); err != nil {
		t.Fatal(err)
	}
	plain := t.TempDir()
	if err := os.MkdirAll(filepath.Join(plain, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	at := []struct {
		dir  string
		cmd  string
		want bool
	}{
		{digit, "echo * ; sort 5", true},
		{digit, "ls * | head 5", true},
		{digit, "du -sh * | sort -h 5", true},
		{plain, "ls * | head -5", false},
		{plain, "du -sh * | sort -hr | head -n 20", false},
		{linked, "ls *", true},
		{linked, "ls -la */", true},
		{linked, "echo */*", true},
		{linked, "du *", true},
		{linked, "stat -L *", true},
		{deeper, "ls *", false}, // a/ is listed, the link inside it by name
		{deeper, "ls */*", true},
		{deeper, "ls -d */*", true},
		{plain, "ls -d */*", false},
		{filepath.Join(home, ".ssh"), "ls -la *", false}, // what plain ls shows there
	}
	for _, c := range at {
		d := []string{c.dir}
		got := namesProtectedRead(c.cmd, prefixes, d) || recursiveShellReachesDenied(c.cmd, prefixes, d)
		if got != c.want {
			t.Errorf("in %s: %q: denied = %v, want %v", filepath.Base(c.dir), c.cmd, got, c.want)
		}
	}
}
