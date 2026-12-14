package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// rememberLookups turns RememberFileLookups on for one test, with no
// answers kept from before it.
func rememberLookups(t *testing.T) {
	t.Helper()
	RememberFileLookups()
	ForgetFileLookups()
	t.Cleanup(stopRememberingFileLookups)
}

// memoTree is a working directory next to a protected directory, with a
// link to the protected directory and an ordinary file.
type memoTree struct {
	root, guard, link, work string
}

func newMemoTree(t *testing.T) memoTree {
	t.Helper()
	root := t.TempDir()
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	m := memoTree{
		root:  root,
		guard: filepath.Join(root, "guard"),
		link:  filepath.Join(root, "link"),
		work:  filepath.Join(root, "work"),
	}
	for _, d := range []string{m.guard, m.work} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(m.guard, "secret"), filepath.Join(m.work, "ok.txt")} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(m.guard, m.link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	return m
}

func memoEnv(tool, group string, params map[string]any, cwd string) *domain.ActionEnvelope {
	raw, _ := json.Marshal(params)
	return &domain.ActionEnvelope{ToolName: tool, ToolGroup: group, Cwd: cwd, Parameters: raw}
}

// memoEnvelopes reach the protected directory by name, through the link,
// through relative paths, variables in each assignment form and wrapper
// programs, and include calls that do not reach it.
func memoEnvelopes(m memoTree) []*domain.ActionEnvelope {
	g, l := m.guard, m.link
	cmds := []string{
		"cat ../guard/secret",
		"cat ../link/secret",
		"cat " + g + "/secret",
		"VAR=x cat ../link/secret",
		"export F=" + g + "/secret; cat $F",
		"env VAR=x cat ../link/secret",
		"declare -x D=" + l + "; cat \"$D/secret\"",
		"D=" + l + " cat \"$D\"/secret",
		"sudo cat ../guard/secret",
		"nice -n 5 cat '../link/secret'",
		"timeout 5 cat ../guard/*",
		"echo ../link/secret | xargs cat",
		"rm -rf ../link/",
		"cp ok.txt ../link/x",
		"echo hi > ../guard/x",
		"ls",
		"ls ..",
		"cat ok.txt",
		"git status",
		"cd .. && grep -r PRIVATE .",
		"find .. -name secret",
	}
	var out []*domain.ActionEnvelope
	for _, c := range cmds {
		out = append(out, memoEnv("bash", "shell", map[string]any{"command": c}, m.work))
	}
	out = append(out,
		memoEnv("read", "filesystem", map[string]any{"file_path": l + "/secret"}, m.work),
		memoEnv("read", "filesystem", map[string]any{"file_path": m.work + "/ok.txt"}, m.work),
		memoEnv("write", "filesystem", map[string]any{"file_path": l + "/new", "content": "x"}, m.work),
		memoEnv("edit", "filesystem", map[string]any{"file_path": "../guard/secret", "old_string": "x", "new_string": "y"}, m.work),
		memoEnv("glob", "filesystem", map[string]any{"pattern": "../*/secret"}, m.work),
	)
	return out
}

type memoVerdict struct {
	write, read             bool
	writeReason, readReason string
}

func memoDecide(envs []*domain.ActionEnvelope, prefixes []string) []memoVerdict {
	out := make([]memoVerdict, len(envs))
	for i, e := range envs {
		out[i].write, out[i].writeReason = ViolatesProtectedPaths(e, prefixes)
		out[i].read, out[i].readReason = ViolatesProtectedReadPaths(e, prefixes)
	}
	return out
}

// TestRememberedLookupsKeepProtectDecisions checks that the write and read
// floors decide every variant the same, with the same reason, whether the
// file lookups are remembered or not, and when the remembered answers are
// used a second time.
func TestRememberedLookupsKeepProtectDecisions(t *testing.T) {
	m := newMemoTree(t)
	envs := memoEnvelopes(m)
	prefixes := []string{m.guard}
	want := memoDecide(envs, prefixes)
	hits, misses := 0, 0
	for _, v := range want {
		if v.write || v.read {
			hits++
		} else {
			misses++
		}
	}
	if hits == 0 || misses == 0 {
		t.Fatalf("the variants must include calls that are and are not denied: %d denied, %d not", hits, misses)
	}
	rememberLookups(t)
	for round := 0; round < 2; round++ {
		got := memoDecide(envs, prefixes)
		for i := range envs {
			if got[i] != want[i] {
				t.Errorf("round %d %s %s: remembered %+v, not remembered %+v", round, envs[i].ToolName, envs[i].Parameters, got[i], want[i])
			}
		}
	}
}

// TestForgetFileLookupsSeesChanges checks that remembered answers stay until
// ForgetFileLookups, and that a decision after it sees a link made since.
func TestForgetFileLookupsSeesChanges(t *testing.T) {
	m := newMemoTree(t)
	rememberLookups(t)
	alias := filepath.Join(m.root, "alias")
	if _, err := sysLstat(alias); !os.IsNotExist(err) {
		t.Fatalf("lstat of a missing path: %v", err)
	}
	before, _ := sysListDir(m.root)
	if err := os.Symlink(m.guard, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := sysLstat(alias); !os.IsNotExist(err) {
		t.Fatalf("the remembered answer was not kept: %v", err)
	}
	ForgetFileLookups()
	fi, err := sysLstat(alias)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("after ForgetFileLookups the new link is not seen: %v %v", fi, err)
	}
	after, _ := sysListDir(m.root)
	if len(after) != len(before)+1 {
		t.Fatalf("listing after ForgetFileLookups has %d entries, want %d", len(after), len(before)+1)
	}
	env := memoEnv("bash", "shell", map[string]any{"command": "cat ../alias/secret"}, m.work)
	if hit, reason := ViolatesProtectedReadPaths(env, []string{m.guard}); !hit {
		t.Fatalf("a read through a link made before ForgetFileLookups was not denied: %q", reason)
	}
}

// TestRememberedLookupAsksTheSystemOnce checks that a remembered lookup of a
// path goes to the system once, each operation on its own, and that every
// lookup goes to the system when lookups are not remembered.
func TestRememberedLookupAsksTheSystemOnce(t *testing.T) {
	m := newMemoTree(t)
	asked := map[string]int{}
	var mu sync.Mutex
	old := fsTrace
	fsTrace = func(op, p string) {
		mu.Lock()
		asked[op+" "+p]++
		mu.Unlock()
	}
	t.Cleanup(func() { fsTrace = old })
	look := func() {
		sysLstat(m.link)
		sysStat(m.link)
		sysReadlink(m.link)
		sysReadDir(m.guard)
		sysListDir(m.guard)
		sysEvalSymlinks(m.link)
		sysLstat(filepath.Join(m.root, "missing"))
	}
	look()
	look()
	for k, n := range asked {
		if n != 2 {
			t.Fatalf("without remembering, %s was asked %d times, want 2", k, n)
		}
	}
	clear(asked)
	rememberLookups(t)
	look()
	look()
	if len(asked) != 7 {
		t.Fatalf("remembered lookups asked %d questions, want 7: %v", len(asked), asked)
	}
	for k, n := range asked {
		if n != 1 {
			t.Fatalf("remembered, %s was asked %d times, want 1", k, n)
		}
	}
}

// TestRememberedListingIsACopy checks that a caller that changes a listing
// it got does not change the listing the next caller gets.
func TestRememberedListingIsACopy(t *testing.T) {
	m := newMemoTree(t)
	rememberLookups(t)
	for _, list := range []func(string) ([]os.DirEntry, error){sysReadDir, sysListDir} {
		first, err := list(m.root)
		if err != nil || len(first) == 0 {
			t.Fatalf("listing: %v %v", first, err)
		}
		names := func(es []os.DirEntry) string {
			var b strings.Builder
			for _, e := range es {
				b.WriteString(e.Name() + ",")
			}
			return b.String()
		}
		want := names(first)
		first[0] = first[len(first)-1]
		first = append(first[:0], first[1:]...)
		again, _ := list(m.root)
		if got := names(again); got != want {
			t.Fatalf("remembered listing changed by a caller: %s, want %s", got, want)
		}
	}
}

// TestRememberedLookupsConcurrent runs lookups and ForgetFileLookups from
// several goroutines, as a check that runs past its budget does while the
// caller goes on. Run with -race.
func TestRememberedLookupsConcurrent(t *testing.T) {
	m := newMemoTree(t)
	rememberLookups(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if _, err := sysLstat(m.link); err != nil {
					t.Error(err)
					return
				}
				if es, _ := sysListDir(m.root); len(es) != 3 {
					t.Errorf("listing has %d entries, want 3", len(es))
					return
				}
				if r, _ := sysEvalSymlinks(m.link); r != m.guard {
					t.Errorf("link resolved to %q, want %q", r, m.guard)
					return
				}
				if i == 0 && j%20 == 0 {
					ForgetFileLookups()
				}
			}
		}(i)
	}
	wg.Wait()
}

// guardLookups makes lookups go part by part, as on a system with a remote
// mount, by adding mnt to the mount list for one test.
func guardLookups(t *testing.T, mnt string) {
	t.Helper()
	netRemoteOnce.Do(loadRemoteMounts)
	saved := netRemoteMounts
	t.Cleanup(func() { netRemoteMounts = saved; fsTrace = nil })
	netRemoteMounts = append(append([]string{}, saved...), strings.TrimRight(netInternal(filepath.ToSlash(mnt)), "/"))
	if !fsGuarded() {
		t.Fatal("lookups do not go part by part with a remote mount")
	}
}

// walkTree is a memoTree with a remote mount and links of each kind: to the
// mount, relative, dangling and in a loop.
func walkTree(t *testing.T) (memoTree, []string) {
	t.Helper()
	m := newMemoTree(t)
	mnt := filepath.Join(m.root, "mnt")
	if err := os.MkdirAll(filepath.Join(mnt, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	links := [][2]string{
		{"guard", filepath.Join(m.root, "rel")},
		{"../link/secret", filepath.Join(m.work, "up")},
		{mnt, filepath.Join(m.root, "tomnt")},
		{filepath.Join(m.root, "nowhere"), filepath.Join(m.root, "dangling")},
		{filepath.Join(m.root, "loopb"), filepath.Join(m.root, "loopa")},
		{filepath.Join(m.root, "loopa"), filepath.Join(m.root, "loopb")},
	}
	for _, l := range links {
		if err := os.Symlink(l[0], l[1]); err != nil {
			t.Fatal(err)
		}
	}
	guardLookups(t, mnt)
	r := m.root
	paths := []string{
		m.guard, m.guard + "/secret", m.link, m.link + "/secret",
		r + "/rel/secret", r + "/work/up", r + "/work/../link/./secret",
		r + "/tomnt", r + "/tomnt/sub", mnt, mnt + "/sub",
		r + "/dangling", r + "/dangling/x", r + "/loopa", r + "/loopa/x",
		r + "/missing", r + "/missing/deeper", r, "/",
		"ok.txt", "../link/secret", "up", "../rel", "../tomnt/sub", "../loopa", "./../guard//secret/",
	}
	t.Chdir(m.work)
	return m, paths
}

type walkEnd struct{ dest, err string }

func walkAll(paths []string) []walkEnd {
	var out []walkEnd
	for _, p := range paths {
		for _, follow := range []bool{true, false} {
			d, err := fsChain(p, follow)
			e := walkEnd{dest: d}
			if err != nil {
				e.err = err.Error()
			}
			out = append(out, e)
		}
	}
	return out
}

// TestRememberedWalksMatchFreshWalks checks that a remembered walk of each
// kind of path gives what a walk with nothing remembered gives, the first
// time and the second, errors included.
func TestRememberedWalksMatchFreshWalks(t *testing.T) {
	_, paths := walkTree(t)
	want := walkAll(paths)
	kinds := map[string]bool{}
	for _, w := range want {
		switch {
		case w.err == "":
			kinds["ok"] = true
		case w.err == errRemoteMount.Error():
			kinds["remote"] = true
		case w.err == errTooManyLinks.Error():
			kinds["loop"] = true
		default:
			kinds["missing"] = true
		}
	}
	if len(kinds) != 4 {
		t.Fatalf("the paths must give each kind of result, got %v", kinds)
	}
	rememberLookups(t)
	for round := 0; round < 2; round++ {
		got := walkAll(paths)
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("round %d %q follow=%v: remembered %+v, fresh %+v", round, paths[i/2], i%2 == 0, got[i], want[i])
			}
		}
	}
}

// TestRememberedWalkAsksTheSystemOnce checks that a second walk of a path
// does not ask the system about its parts again.
func TestRememberedWalkAsksTheSystemOnce(t *testing.T) {
	m, paths := walkTree(t)
	rememberLookups(t)
	walkAll(paths)
	var asked []string
	fsTrace = func(op, p string) {
		// The working directory is looked up for each relative path, as
		// it may change between calls.
		if op != "stat" || p != m.work {
			asked = append(asked, op+" "+p)
		}
	}
	walkAll(paths)
	if len(asked) != 0 {
		t.Fatalf("a second walk asked the system %d times: %v", len(asked), asked)
	}
}

// TestForgetFileLookupsForgetsWalks checks that a remembered walk stays
// until ForgetFileLookups, and that a walk after it sees a link that was
// changed. A walk gives the path in the system's own form, so the wanted
// paths are joined with filepath.Join.
func TestForgetFileLookupsForgetsWalks(t *testing.T) {
	m, _ := walkTree(t)
	rememberLookups(t)
	for _, p := range []string{m.link + "/secret", "../link/secret"} {
		if d, err := fsChain(p, true); err != nil || d != filepath.Join(m.guard, "secret") {
			t.Fatalf("walk of %s: %q %v", p, d, err)
		}
	}
	if err := os.Remove(m.link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(m.work, m.link); err != nil {
		t.Fatal(err)
	}
	if d, _ := fsChain(m.link+"/secret", true); d != filepath.Join(m.guard, "secret") {
		t.Fatalf("the remembered walk was not kept: %q", d)
	}
	if _, err := fsChain(m.link+"/ok.txt", true); err == nil {
		t.Fatal("a walk before ForgetFileLookups saw the changed link")
	}
	ForgetFileLookups()
	for _, p := range []string{m.link + "/ok.txt", "../link/ok.txt"} {
		if d, err := fsChain(p, true); err != nil || d != filepath.Join(m.work, "ok.txt") {
			t.Fatalf("after ForgetFileLookups the walk of %s gives %q %v, want the new target", p, d, err)
		}
	}
}

// TestWalkStartedBeforeForgetIsNotKept checks that a walk that was under
// way when ForgetFileLookups ran does not keep its result or the answer it
// was waiting for, so the next walk asks the system again.
func TestWalkStartedBeforeForgetIsNotKept(t *testing.T) {
	m, _ := walkTree(t)
	rememberLookups(t)
	once := false
	fsTrace = func(op, p string) {
		if !once && op == "lstat" && p == m.link {
			once = true
			ForgetFileLookups()
		}
	}
	if d, err := fsChain(m.link+"/secret", true); err != nil || d != filepath.Join(m.guard, "secret") {
		t.Fatalf("walk: %q %v", d, err)
	}
	if !once {
		t.Fatal("the walk did not look up the link")
	}
	asked := 0
	fsTrace = func(op, p string) {
		if op == "lstat" && p == m.link {
			asked++
		}
	}
	if d, err := fsChain(m.link+"/secret", true); err != nil || d != filepath.Join(m.guard, "secret") {
		t.Fatalf("second walk: %q %v", d, err)
	}
	if asked != 1 {
		t.Fatalf("the second walk asked about the link %d times, want 1: the first walk's result was kept", asked)
	}
}

// TestRememberedWalksKeepProtectDecisions checks that the write and read
// floors decide every variant the same, with the same reason, when lookups
// go part by part and the walks are remembered.
func TestRememberedWalksKeepProtectDecisions(t *testing.T) {
	m, _ := walkTree(t)
	envs := memoEnvelopes(m)
	envs = append(envs,
		memoEnv("bash", "shell", map[string]any{"command": "cat ../rel/secret"}, m.work),
		memoEnv("bash", "shell", map[string]any{"command": "VAR=../rel/secret; cat \"$VAR\""}, m.work),
		memoEnv("bash", "shell", map[string]any{"command": "cat up"}, m.work),
		memoEnv("bash", "shell", map[string]any{"command": "sudo -u root cat ../loopa ../dangling"}, m.work),
		memoEnv("bash", "shell", map[string]any{"command": "cat ../tomnt/sub/x"}, m.work),
	)
	prefixes := []string{m.guard, filepath.Join(m.root, "mnt", "sub")}
	want := memoDecide(envs, prefixes)
	hits := 0
	for _, v := range want {
		if v.write || v.read {
			hits++
		}
	}
	if hits == 0 || hits == len(want) {
		t.Fatalf("the variants must include calls that are and are not denied: %d of %d denied", hits, len(want))
	}
	rememberLookups(t)
	for round := 0; round < 2; round++ {
		got := memoDecide(envs, prefixes)
		for i := range envs {
			if got[i] != want[i] {
				t.Errorf("round %d %s %s: remembered %+v, not remembered %+v", round, envs[i].ToolName, envs[i].Parameters, got[i], want[i])
			}
		}
	}
}

// checkLookups runs check with fsTrace set and returns how many times the
// system was asked about each operation and path. The working directory is
// left out: it is looked up for each relative path, as it may change.
func checkLookups(m memoTree, check func()) map[string]int {
	asked := map[string]int{}
	fsTrace = func(op, p string) {
		if op != "stat" || p != m.work {
			asked[op+" "+p]++
		}
	}
	defer func() { fsTrace = nil }()
	check()
	return asked
}

// TestCheckAsksTheSystemOncePerPath checks that one check of the write or
// the read floor, with lookups not remembered and no call scope open, asks
// the system about each path once. Before each check kept its answers, one
// check of cd .. && grep -r PRIVATE . asked 76,121 times about 31 paths,
// and on Windows it ran past protectBudget.
func TestCheckAsksTheSystemOncePerPath(t *testing.T) {
	m, _ := walkTree(t)
	prefixes := []string{m.guard, filepath.Join(m.root, "mnt", "sub")}
	envs := append(memoEnvelopes(m), memoEnv("bash", "shell", map[string]any{"command": "cd .. && grep -r PRIVATE ."}, m.work))
	for _, e := range envs {
		for name, check := range map[string]func(){
			"write": func() { ViolatesProtectedPaths(e, prefixes) },
			"read":  func() { ViolatesProtectedReadPaths(e, prefixes) },
		} {
			for q, n := range checkLookups(m, check) {
				if n > 1 {
					t.Errorf("%s check of %s asked %q %d times", name, e.Parameters, q, n)
				}
			}
		}
	}
}

// TestCheckScopeEndsWithTheCheck checks that the scope a check opens is
// closed when the check returns, and that a check after a link changed sees
// the new target.
func TestCheckScopeEndsWithTheCheck(t *testing.T) {
	m := newMemoTree(t)
	prefixes := []string{m.guard}
	e := memoEnv("bash", "shell", map[string]any{"command": "cat ../link/ok.txt"}, m.work)
	if hit, _ := ViolatesProtectedReadPaths(e, prefixes); !hit {
		t.Fatal("a read through the link to the protected directory was allowed")
	}
	ViolatesProtectedPaths(e, prefixes)
	netScope.mu.Lock()
	depth, canon := netScope.depth, netScope.canon
	netScope.mu.Unlock()
	fsLookups.Lock()
	scope := fsLookups.scope
	fsLookups.Unlock()
	if depth != 0 || canon != nil || scope != nil {
		t.Fatalf("after the checks a scope is still open: depth %d, forms kept %v, answers kept %v", depth, canon != nil, scope != nil)
	}
	if err := os.Remove(m.link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(m.work, m.link); err != nil {
		t.Fatal(err)
	}
	if hit, reason := ViolatesProtectedReadPaths(e, prefixes); hit {
		t.Fatalf("after the link was changed the read is denied: %s", reason)
	}
}

// TestCheckUsesTheCallersScope checks that a check in a scope a caller
// opened (BeginCallScope) uses it: a second check in the scope asks the
// system nothing new.
func TestCheckUsesTheCallersScope(t *testing.T) {
	m, _ := walkTree(t)
	prefixes := []string{m.guard}
	e := memoEnv("bash", "shell", map[string]any{"command": "cd .. && grep -r PRIVATE ."}, m.work)
	end := BeginCallScope()
	defer end()
	ViolatesProtectedPaths(e, prefixes)
	ViolatesProtectedReadPaths(e, prefixes)
	asked := checkLookups(m, func() {
		ViolatesProtectedPaths(e, prefixes)
		ViolatesProtectedReadPaths(e, prefixes)
	})
	if len(asked) != 0 {
		t.Fatalf("checks in the caller's scope asked the system again: %v", asked)
	}
}

// TestScopeKeepsNoResultFoundBefore checks that a result found while one
// scope was open is not kept in the scope that replaced it: a lookup, a
// walk, the targets of newNetCtx and the canonical forms of a path.
func TestScopeKeepsNoResultFoundBefore(t *testing.T) {
	m, _ := walkTree(t)
	end := BeginCallScope()
	t.Cleanup(func() { end() })
	// renew ends the open scope and opens a new one.
	renew := func() {
		end()
		end = BeginCallScope()
	}
	scopeHas := func() (answers, chains int) {
		fsLookups.Lock()
		defer fsLookups.Unlock()
		if fsLookups.scope == nil {
			t.Fatal("no scope is open")
		}
		return len(fsLookups.scope.answers), len(fsLookups.scope.chains)
	}

	q := fsQuestion{op: "lstat", path: m.guard}
	fsAsk(q, func() fsAnswer {
		renew()
		return fsAnswer{name: "old"}
	})
	if a, _ := scopeHas(); a != 0 {
		t.Fatalf("the new scope kept %d answers found before it began", a)
	}
	asked := 0
	if a := fsAsk(q, func() fsAnswer { asked++; return fsAnswer{name: "new"} }); asked != 1 || a.name != "new" {
		t.Fatalf("lookup in the new scope: asked %d times, answer %q; want 1, new", asked, a.name)
	}

	// ForgetFileLookups during a lookup keeps the scope open but forgets
	// what it held: the lookup in progress is not kept either.
	q2 := fsQuestion{op: "lstat", path: m.work}
	fsAsk(q2, func() fsAnswer {
		ForgetFileLookups()
		return fsAnswer{name: "old"}
	})
	if a, _ := scopeHas(); a != 0 {
		t.Fatalf("after ForgetFileLookups the scope kept %d answers", a)
	}
	asked = 0
	if a := fsAsk(q2, func() fsAnswer { asked++; return fsAnswer{name: "new"} }); asked != 1 || a.name != "new" {
		t.Fatalf("lookup after ForgetFileLookups: asked %d times, answer %q; want 1, new", asked, a.name)
	}

	once := false
	fsTrace = func(op, p string) {
		if !once && op == "lstat" && p == m.link {
			once = true
			renew()
		}
	}
	t.Cleanup(func() { fsTrace = nil })
	if d, err := fsChain(m.link+"/secret", true); err != nil || d != filepath.Join(m.guard, "secret") {
		t.Fatalf("walk: %q %v", d, err)
	}
	if !once {
		t.Fatal("the walk did not look up the link")
	}
	fsTrace = nil
	scopeHas()
	fsLookups.Lock()
	_, kept := fsLookups.scope.chains[fsChainWalk{abs: m.link + "/secret", follow: true}]
	fsLookups.Unlock()
	if kept {
		t.Fatal("the new scope kept a walk started before it began")
	}

	_, gen := netTemplateGet("k")
	renew()
	netTemplatePut("k", &netCtx{b: &netBudget{}, fs: &netFS{}}, gen)
	if tpl, _ := netTemplateGet("k"); tpl != nil {
		t.Fatal("the new scope kept targets found before it began")
	}

	_, gen, _ = scopedCanonical(m.guard)
	renew()
	keepCanonical(m.guard, []string{"/old"}, gen)
	if out, _, ok := scopedCanonical(m.guard); ok {
		t.Fatalf("the new scope kept canonical forms found before it began: %q", out)
	}
}

// TestRememberedWalksConcurrent runs walks and ForgetFileLookups from
// several goroutines. Run with -race.
func TestRememberedWalksConcurrent(t *testing.T) {
	m, paths := walkTree(t)
	want := walkAll(paths)
	rememberLookups(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				got := walkAll(paths)
				for k := range want {
					if got[k] != want[k] {
						t.Errorf("%q: %+v, want %+v", paths[k/2], got[k], want[k])
						return
					}
				}
				if d, _ := fsEvalSymlinks(m.link); d != m.guard {
					t.Errorf("link resolved to %q, want %q", d, m.guard)
					return
				}
				if i == 0 && j%10 == 0 {
					ForgetFileLookups()
				}
			}
		}(i)
	}
	wg.Wait()
}
