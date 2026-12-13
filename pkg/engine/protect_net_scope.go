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
// Outside a scope (a server that runs for a long time) nothing is kept.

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
	m     map[string]*netTemplate
	// canon holds the answers of canonicalCandidates. The protected
	// paths are made canonical again for each word a check compares with
	// them (isProperAncestor, equalsProtected), and each time links are
	// followed on the file system: on Windows one decision spent seconds
	// on it.
	canon map[string][]string
}

// BeginCallScope opens a call scope for one decision and returns the
// function that closes it. A new scope starts with nothing kept, so a
// decision never reads what an earlier decision found. Scopes that are
// open at the same time share what is kept until the last one closes.
func BeginCallScope() (end func()) {
	netScope.mu.Lock()
	netScope.depth++
	netScope.m = map[string]*netTemplate{}
	netScope.canon = map[string][]string{}
	netScope.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			netScope.mu.Lock()
			netScope.depth--
			if netScope.depth == 0 {
				netScope.m = nil
				netScope.canon = nil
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

func netTemplateGet(key string) *netTemplate {
	netScope.mu.Lock()
	defer netScope.mu.Unlock()
	if netScope.m == nil {
		return nil
	}
	return netScope.m[key]
}

// netTemplatePut keeps the state of c, made by newNetCtx for key before it
// read the command, when a scope is open.
func netTemplatePut(key string, c *netCtx) {
	netScope.mu.Lock()
	defer netScope.mu.Unlock()
	if netScope.m == nil {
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
// open scope.
func scopedCanonical(p string) ([]string, bool) {
	netScope.mu.Lock()
	defer netScope.mu.Unlock()
	out, ok := netScope.canon[p]
	if !ok {
		return nil, false
	}
	return append([]string(nil), out...), true
}

// keepCanonical keeps the canonical forms of p when a scope is open.
func keepCanonical(p string, out []string) {
	netScope.mu.Lock()
	defer netScope.mu.Unlock()
	if netScope.canon != nil {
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
