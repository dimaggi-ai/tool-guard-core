package engine

// Regression tests for the findings of the 0.9.0 read-mediation review round.
// Two independent reviews (one ran about 90 PreToolUse payloads through the
// built binary, the other read the code) reported the same set of holes. Each
// test names the finding it pins.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

func reviewEnv(t *testing.T, tool, group, cwd string, params map[string]interface{}) *domain.ActionEnvelope {
	t.Helper()
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}
	return &domain.ActionEnvelope{ToolName: tool, ToolGroup: group, Cwd: cwd, Parameters: raw}
}

// Finding A1 (BLOCKER in both reviews): a search rooted ABOVE a denied subtree
// reads it, and matching the scope only against "is the scope under the denied
// prefix" answered no.
func TestReadClassify_SearchScopeReachesDeniedPrefix(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	keys := filepath.Join(repo, "keys")
	if err := os.MkdirAll(keys, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keys, "id_ed25519"), []byte("KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	denied := &domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: []string{keys}}}

	cases := []struct {
		name   string
		tool   string
		params map[string]interface{}
		want   bool
	}{
		{"grep of the parent tree", "grep", map[string]interface{}{"path": repo, "pattern": "SECRET"}, true},
		{"glob of the parent tree", "glob", map[string]interface{}{"pattern": repo + "/**/id_ed25519"}, true},
		{"ls of the parent dir", "ls", map[string]interface{}{"path": repo}, true},
		{"search rooted at cwd above the subtree", "grep", map[string]interface{}{"pattern": "SECRET"}, true},
		{"a plain read of a sibling file", "read", map[string]interface{}{"file_path": filepath.Join(repo, "a.go")}, false},
		{"a read of the key itself", "read", map[string]interface{}{"file_path": filepath.Join(keys, "id_ed25519")}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fired, reason := evalReadTool(t, tc.tool, "filesystem", denied, tc.params, repo)
			if fired != tc.want {
				t.Fatalf("fired=%v want=%v reason=%q", fired, tc.want, reason)
			}
		})
	}

	// The same rule on the operator floor, which had the identical hole.
	env := reviewEnv(t, "Grep", "filesystem", repo, map[string]interface{}{"path": repo, "pattern": "SECRET"})
	if hit, reason := ViolatesProtectedReadPaths(env, []string{keys}); !hit {
		t.Fatalf("the floor must deny a search whose root contains a protected prefix, got %q", reason)
	}
	env = reviewEnv(t, "Read", "filesystem", repo, map[string]interface{}{"file_path": filepath.Join(repo, "a.go")})
	if hit, _ := ViolatesProtectedReadPaths(env, []string{keys}); hit {
		t.Fatal("a plain read of a sibling file must not be denied by the floor")
	}
}

// Finding A1 for the shell door: a recursive command reaches the denied
// subtree from above without ever naming it.
func TestReadClassify_RecursiveShellReachesDeniedPrefix(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	keys := filepath.Join(repo, "keys")
	if err := os.MkdirAll(keys, 0o755); err != nil {
		t.Fatal(err)
	}
	denied := &domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: []string{keys}}}

	// Bash reads an unquoted backslash as an escape, so the paths in these
	// commands are written with forward slashes. No change on Unix.
	shRepo := filepath.ToSlash(repo)
	cases := []struct {
		name    string
		command string
		want    bool
	}{
		{"grep -r over the parent", "grep -r SECRET " + shRepo, true},
		{"find with -exec cat", "find " + shRepo + " -name id_ed25519 -exec cat {} +", true},
		{"tar of the parent tree", "tar cf - " + shRepo, true},
		{"a single-file cat of a sibling", "cat " + shRepo + "/a.go", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fired, reason := evalReadTool(t, "Bash", "shell", denied, map[string]interface{}{"command": tc.command}, repo)
			if fired != tc.want {
				t.Fatalf("fired=%v want=%v reason=%q", fired, tc.want, reason)
			}
		})
	}

	env := reviewEnv(t, "Bash", "shell", repo, map[string]interface{}{"command": "grep -r SECRET " + shRepo})
	if hit, _ := ViolatesProtectedReadPaths(env, []string{keys}); !hit {
		t.Fatal("the floor must deny a recursive command that reaches a protected prefix from above")
	}
}

// A recursive command that names the denied subtree's parent as ".", ".."
// or "/" reaches it as well: `grep -rn foo .` in the home directory read
// ~/.ssh and was allowed. The words count only in the simple command that
// walks, and "." is read under the directory each `cd` leaves.
func TestReadClassify_RecursiveDirWords(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	keys := filepath.Join(repo, "keys")
	sub := filepath.Join(repo, "sub")
	for _, d := range []string{keys, sub} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	denied := &domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: []string{keys}}}

	cases := []struct {
		cwd, command string
		want         bool
	}{
		{repo, "grep -rn SECRET .", true},
		{sub, "grep -rn SECRET ..", true},
		{sub, "find / -name id_ed25519", true},
		{sub, "cd " + filepath.ToSlash(repo) + " && grep -rn SECRET .", true},
		{sub, "cd .. && du -sh .", true},
		{sub, "grep -rn SECRET .", false},
		{repo, "cd sub && grep -rn SECRET .", false},
		{repo, "git add . && git commit -m x", false},
		{repo, "rm -rf build; echo .", false},
		{repo, "rm -rf build; echo /", false},
		{repo, "rm -rf .", false},
	}
	for _, tc := range cases {
		t.Run(tc.command, func(t *testing.T) {
			if runtime.GOOS == "windows" && strings.Contains(tc.command, "find /") {
				// "/" is the root of the guard's current drive on Windows, which
				// need not hold the temporary directory.
				t.Skip("Unix root")
			}
			fired, reason := evalReadTool(t, "Bash", "shell", denied, map[string]interface{}{"command": tc.command}, tc.cwd)
			if fired != tc.want {
				t.Fatalf("cwd %s: fired=%v want=%v reason=%q", tc.cwd, fired, tc.want, reason)
			}
		})
	}
}

// Findings A2 and E1 (MAJOR in both reviews): a reader named by another
// runtime is not in the table, was regrouped into `shell`, and a shell-shaped
// call with no command parameter was judged by nothing at all.
func TestReadClassify_HarnessReaderNamesAndSpellings(t *testing.T) {
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	if err := os.MkdirAll(keys, 0o755); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(keys, "id_ed25519")
	denied := &domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: []string{keys}}}

	cases := []struct{ tool, group, keyParam string }{
		{"view_file", "filesystem", "file_path"},            // Antigravity; grouping regression
		{"view_file", "shell", "file_path"},                 // grouped as shell, carries no command
		{"list_dir", "filesystem", "path"},                  // Antigravity
		{"search_file_content", "filesystem", "searchPath"}, // Antigravity search
		{"mcp__filesystem__read_text_file", "filesystem", "path"},
		{"mcp__desktop__list_dir", "filesystem", "path"},
		{"Read", "filesystem", "file_path"},
	}
	for _, tc := range cases {
		t.Run(tc.tool+"/"+tc.keyParam, func(t *testing.T) {
			if !IsFileReadTool(tc.tool) {
				t.Fatalf("%s must be recognised as a file-read tool", tc.tool)
			}
			fired, reason := evalReadTool(t, tc.tool, tc.group, denied, map[string]interface{}{tc.keyParam: key}, root)
			if !fired {
				t.Fatalf("%s with %s=%s must fire the deny list, got %q", tc.tool, tc.keyParam, key, reason)
			}
		})
	}

	// The floor must see them too.
	env := reviewEnv(t, "view_file", "shell", root, map[string]interface{}{"file_path": key})
	if hit, _ := ViolatesProtectedReadPaths(env, []string{keys}); !hit {
		t.Fatal("the floor must deny view_file of a protected path even when the group says shell")
	}
}

// Finding A3 (MAJOR in both reviews): a shell call that runs in a directory
// the tool names opens relative paths there, and only the floor knew.
func TestReadClassify_ShellWorkdirAnchorsRelativeTargets(t *testing.T) {
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	if err := os.MkdirAll(keys, 0o755); err != nil {
		t.Fatal(err)
	}
	denied := &domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: []string{keys}}}

	for _, key := range []string{"workdir", "working_directory", "cwd"} {
		t.Run(key, func(t *testing.T) {
			fired, reason := evalReadTool(t, "Bash", "shell", denied, map[string]interface{}{
				"command": "cat ./id_ed25519",
				key:       keys,
			}, root)
			if !fired {
				t.Fatalf("%s must anchor a relative shell target, got %q", key, reason)
			}
		})
	}
}

// Finding B5 (false positive): shell confinement interrupted on the command
// word and on `2>/dev/null`.
func TestReadClassify_ShellConfinementSkipsDevicePathsAndCommandWord(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	confine := &domain.ReadClassify{Require: domain.ReadRequire{ShellAllowedPathPrefixes: []string{repo}}}

	ordinary := []string{
		"go test ./... 2>/dev/null",
		"/usr/bin/env go build ./cmd/app",
		"cargo build > /dev/stdout",
		"cat " + filepath.ToSlash(filepath.Join(repo, "main.go")),
		"echo done",
	}
	for _, cmd := range ordinary {
		t.Run(cmd, func(t *testing.T) {
			if runtime.GOOS == "windows" && strings.HasPrefix(cmd, "/usr/bin/env") {
				t.Skip("a Unix program path")
			}
			fired, reason := evalReadTool(t, "Bash", "shell", confine, map[string]interface{}{"command": cmd}, repo)
			if fired {
				t.Fatalf("ordinary command interrupted: %q -> %q", cmd, reason)
			}
		})
	}

	fired, _ := evalReadTool(t, "Bash", "shell", confine, map[string]interface{}{"command": "cat " + filepath.ToSlash(filepath.Join(root, "outside.txt"))}, repo)
	if !fired {
		t.Fatal("a shell read outside every shell_allowed_path_prefixes root must still fire")
	}
}

// Static-review finding: a lexical join resolved "LINK/.." as text, so a read
// through a symlinked directory with a `..` segment was judged at a place the
// call never touched. The kernel follows the link first.
func TestReadClassify_RelativeTraversalThroughSymlinkedDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows removes LINK\\.. from the path before it follows the link, so the read stays in the repo")
	}
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	outside := filepath.Join(root, "outside")
	child := filepath.Join(outside, "child")
	if err := os.MkdirAll(filepath.Join(repo, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(child, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("S"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(child, filepath.Join(repo, "link")); err != nil {
		t.Fatal(err)
	}

	denied := &domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: []string{outside}}}
	fired, reason := evalReadTool(t, "Read", "filesystem", denied, map[string]interface{}{"file_path": "link/../secret"}, repo)
	if !fired {
		t.Fatalf("read of link/../secret opens %s and must fire the deny list, got %q", filepath.Join(outside, "secret"), reason)
	}

	confine := &domain.ReadClassify{Require: domain.ReadRequire{AllowedPathPrefixes: []string{repo}}}
	fired, reason = evalReadTool(t, "Read", "filesystem", confine, map[string]interface{}{"file_path": "link/../secret"}, repo)
	if !fired {
		t.Fatalf("a read that escapes the allowed root through a symlink must fire, got %q", reason)
	}
}

// Finding C4 (MAJOR in both reviews): a case-insensitive file system opens
// ~/.SSH/id_rsa for a request naming ~/.ssh/id_rsa, so a deny must fold case
// THERE. The engine already matches case-aware through matchProtected, which
// asks the file system (fsIgnoresCase) instead of assuming; the reviewers read
// the difference between the leaf and the floor as a missing fold, and on a
// case-sensitive Linux both correctly do not fold. This test pins the real
// contract by replacing the case probe, the hook the code offers for it.
func TestReadClassify_DeniedPrefixFoldsCaseWhenFSFoldsCase(t *testing.T) {
	root := t.TempDir()

	orig := setCaseProbe(fsIgnoresCase)
	defer setCaseProbe(orig)

	cases := []struct {
		name      string
		fsFolds   bool
		wantFired bool
	}{
		{"a case-insensitive file system (macOS, Windows)", true, true},
		{"a case-sensitive file system (Linux)", false, false},
	}
	for i, tc := range cases {
		// A distinct home per case: ignoresCase caches its answer per prefix.
		home := filepath.Join(root, "home"+string(rune('a'+i)))
		ssh := filepath.Join(home, ".ssh")
		if err := os.MkdirAll(ssh, 0o700); err != nil {
			t.Fatal(err)
		}
		setCaseProbe(func(string) bool { return tc.fsFolds })

		t.Run(tc.name, func(t *testing.T) {
			if !tc.fsFolds && runtime.GOOS == "windows" {
				// NTFS resolves .SSH to the real .ssh directory whatever the
				// probe says, so the case-sensitive answer cannot be shown here.
				t.Skip("the file system folds case")
			}
			folded := map[string]interface{}{"file_path": filepath.Join(home, ".SSH", "id_ed25519")}
			denied := &domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: []string{ssh}}}
			fired, reason := evalReadTool(t, "Read", "filesystem", denied, folded, root)
			if fired != tc.wantFired {
				t.Fatalf("leaf fired=%v want=%v reason=%q", fired, tc.wantFired, reason)
			}
			// The leaf and the operator floor must answer the same way, which is
			// what the review found missing.
			env := reviewEnv(t, "Read", "filesystem", root, folded)
			hit, freason := ViolatesProtectedReadPaths(env, []string{ssh})
			if hit != tc.wantFired {
				t.Fatalf("floor hit=%v want=%v reason=%q", hit, tc.wantFired, freason)
			}
		})
	}

	// An allow-list never folds: on a case-sensitive system an allow-listed
	// .ssh is not a licence for a differently spelled directory, so folding
	// there would widen an approved rule.
	home := filepath.Join(root, "homeZ")
	ssh := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(ssh, 0o700); err != nil {
		t.Fatal(err)
	}
	setCaseProbe(func(string) bool { return true })
	confine := &domain.ReadClassify{Require: domain.ReadRequire{AllowedPathPrefixes: []string{ssh}}}
	fired, _ := evalReadTool(t, "Read", "filesystem", confine,
		map[string]interface{}{"file_path": filepath.Join(home, ".SSH", "id_ed25519")}, root)
	if !fired {
		t.Fatal("an allow-list must not accept a differently spelled directory")
	}
}

// Minor review finding: a brace alternation in a glob pattern was read as one
// literal directory name, so the collected prefix named a directory that can
// never exist and the rule could not fire.
func TestReadClassify_BraceGlobStopsTheStaticPrefix(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	first := filepath.Join(home, "keys-a")
	second := filepath.Join(home, "keys-b")
	for _, d := range []string{first, second} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	denied := &domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: []string{first}}}
	fired, reason := evalReadTool(t, "glob", "filesystem", denied,
		map[string]interface{}{"pattern": home + "/{keys-a,keys-b}/id_ed25519"}, root)
	if !fired {
		t.Fatalf("a brace glob that spans a denied directory must fire, got %q", reason)
	}

	// And the pattern still resolves sensibly when it names nothing denied.
	confine := &domain.ReadClassify{Require: domain.ReadRequire{AllowedPathPrefixes: []string{home}}}
	fired, reason = evalReadTool(t, "glob", "filesystem", confine,
		map[string]interface{}{"pattern": home + "/{keys-a,keys-b}/id_ed25519"}, root)
	if fired {
		t.Fatalf("a brace glob inside the allowed root must not fire, got %q", reason)
	}
}
