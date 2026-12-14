package engine

import (
	"strings"
	"sync"
)

// One decision of a hook runs the name check of the net many times: once
// for each reading of each parameter, with the same protected paths. Each
// run finds the protected paths on the file system again (newNetCtx), and
// with a long list of paths that is most of the time of the call. A call
// scope keeps what newNetCtx found the first time and gives a copy of it
// to the next runs in the same scope. It also keeps the canonical forms of
// each path (canonicalCandidates), which the checks ask again for each
// word they compare with a protected path.
//
// The copy is exact: the same targets, the same entries and listings of
// the file system, and the same charge on the budget of the check, so a
// command near the limit of the check is judged as it is without the
// scope. Only the file system is read once per scope and not once per run.
//
// A scope also keeps the answers of the file system (fsAsk, fsChain) when
// RememberFileLookups is off. Each protect check that no caller put in a
// scope opens one of its own (checkScope). The maps are new at the start of
// each check, so a server that runs for a long time keeps what a check
// found until that check ends or another check starts; the check that was
// running then asks the system again. Every answer kept in a scope was
// found after the scope began: a result found before is not kept (gen).
// Without the scope one check asked the system about the same few paths
// tens of thousands of times (cd .. && grep -r x . asked 76,121 times
// about 31 paths), and on Windows, where a lookup is slow, the check ran
// past its budget.

type netTemplate struct {
	targets []netTarget
	fold    bool
	steps   int
	lookups int
	over    bool
	ent     map[string]netEntry
	dirs    map[string]*netDir
}

var netScope struct {
	mu    sync.Mutex
	depth int
	// held counts the open scopes of callers (BeginCallScope). While one is
	// open, a check does not open its own (checkScope).
	held int
	m    map[string]*netTemplate
	// canon holds the answers of canonicalCandidates. The protected
	// paths are made canonical again for each word a check compares with
	// them (isProperAncestor, equalsProtected), and each time links are
	// followed on the file system: on Windows one decision spent seconds
	// on it.
	canon map[string][]string
	// gen counts the times the maps above were replaced. A result found
	// with other maps in place is not kept.
	gen uint64
}

// BeginCallScope opens a call scope for one decision and returns the
// function that closes it. A new scope starts with nothing kept, so a
// decision never reads what was found before it began. Scopes that are
// open at the same time share what is kept until the last one closes.
func BeginCallScope() (end func()) {
	return beginScope(true)
}

// checkScope opens a scope for one protect check, as BeginCallScope does,
// unless a caller has one open: the check then uses that one.
func checkScope() (end func()) {
	return beginScope(false)
}

func beginScope(held bool) (end func()) {
	netScope.mu.Lock()
	if !held && netScope.held > 0 {
		netScope.mu.Unlock()
		return func() {}
	}
	netScope.depth++
	if held {
		netScope.held++
	}
	netScope.m = map[string]*netTemplate{}
	netScope.canon = map[string][]string{}
	netScope.gen++
	fsLookups.Lock()
	fsLookups.scope = newFSMemo()
	fsLookups.Unlock()
	netScope.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			netScope.mu.Lock()
			netScope.depth--
			if held {
				netScope.held--
			}
			if netScope.depth == 0 {
				netScope.m = nil
				netScope.canon = nil
				netScope.gen++
				fsLookups.Lock()
				fsLookups.scope = nil
				fsLookups.Unlock()
			}
			netScope.mu.Unlock()
		})
	}
}

// netTemplateKey is the key of the targets of the protected paths: the
// paths as the policy gives them, and which standard descriptors the
// command leaves free, since a path of /dev or /proc is read by them. The
// home directory and the working directory that expand the paths are the
// same for the whole of one decision.
func netTemplateKey(prefixes []string, stdFree [3]bool) string {
	var b strings.Builder
	for _, s := range stdFree {
		if s {
			b.WriteByte('1')
		} else {
			b.WriteByte('0')
		}
	}
	for _, p := range prefixes {
		b.WriteByte(0)
		b.WriteString(p)
	}
	return b.String()
}

// netTemplateGet returns the state kept for key, and the generation of the
// maps it looked in for netTemplatePut.
func netTemplateGet(key string) (*netTemplate, uint64) {
	netScope.mu.Lock()
	defer netScope.mu.Unlock()
	if netScope.m == nil {
		return nil, netScope.gen
	}
	return netScope.m[key], netScope.gen
}

// netTemplatePut keeps the state of c, made by newNetCtx for key before it
// read the command, when a scope is open and the maps are still those of
// gen.
func netTemplatePut(key string, c *netCtx, gen uint64) {
	netScope.mu.Lock()
	defer netScope.mu.Unlock()
	if netScope.m == nil || netScope.gen != gen {
		return
	}
	if _, ok := netScope.m[key]; ok {
		return
	}
	netScope.m[key] = &netTemplate{
		targets: append([]netTarget(nil), c.targets...),
		fold:    c.fold,
		steps:   c.b.steps,
		lookups: c.b.lookups,
		over:    c.b.over,
		ent:     copyNetEntries(c.fs.ent),
		dirs:    copyNetDirs(c.fs.dirs),
	}
}

// scopedCanonical returns a copy of the canonical forms of p kept in the
// open scope, and the generation of the maps for keepCanonical.
func scopedCanonical(p string) ([]string, uint64, bool) {
	netScope.mu.Lock()
	defer netScope.mu.Unlock()
	out, ok := netScope.canon[p]
	if !ok {
		return nil, netScope.gen, false
	}
	return append([]string(nil), out...), netScope.gen, true
}

// keepCanonical keeps the canonical forms of p when a scope is open and
// the maps are still those of gen.
func keepCanonical(p string, out []string, gen uint64) {
	netScope.mu.Lock()
	defer netScope.mu.Unlock()
	if netScope.canon != nil && netScope.gen == gen {
		netScope.canon[p] = append([]string(nil), out...)
	}
}

// apply gives c the state kept in t, as newNetCtx would have made it.
func (t *netTemplate) apply(c *netCtx) {
	c.targets = append([]netTarget(nil), t.targets...)
	c.fold = t.fold
	c.b.steps, c.b.lookups, c.b.over = t.steps, t.lookups, t.over
	c.fs.ent = copyNetEntries(t.ent)
	c.fs.dirs = copyNetDirs(t.dirs)
}

func copyNetEntries(m map[string]netEntry) map[string]netEntry {
	out := make(map[string]netEntry, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// copyNetDirs copies the listings. The names, set and short of a listing
// are not changed after readDir makes them, so the copies share them;
// lower is made on use and is made again for each copy.
func copyNetDirs(m map[string]*netDir) map[string]*netDir {
	out := make(map[string]*netDir, len(m))
	for k, d := range m {
		cp := *d
		cp.lower = nil
		out[k] = &cp
	}
	return out
}
