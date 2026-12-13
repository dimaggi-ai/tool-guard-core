package engine

import "testing"

// TestProcMagicTextSkipsEmptyParts pins the text reading of /proc that the
// walk uses at "/" also on a system with no /proc to list (macOS). The
// system reads empty and "." parts as nothing, so "/proc//self/cwd" is
// "/proc/self/cwd". Before the fix only the walk of a real /proc stepped
// over them, and TestFloorReviewReproductions failed on macOS.
func TestProcMagicTextSkipsEmptyParts(t *testing.T) {
	magic := func(word string) bool {
		ms, _ := levelOneChars(word, "")
		pats, _ := buildPatterns(&netBudget{}, ms, true, false, false)
		for _, p := range pats {
			b := &netBudget{}
			set := p.closureOf(p.starts)
			// The state at "/" after the leading slash, then "proc/".
			set = p.step(set, '/', false)
			if s := p.step(p.steps(b, set, "proc"), '/', false); len(s) > 0 && p.procMagic(b, s, true) {
				return true
			}
		}
		return false
	}
	for _, w := range []string{
		"/proc/self/cwd/newfile",
		"/proc//self/cwd/newfile",
		"/proc/./self/cwd/newfile",
		"/proc/self//cwd/newfile",
		"/proc/self/./cwd/newfile",
		"/proc/.//./self/root",
		"/proc/self/task/1//cwd/x",
		"/proc/self/task/./1/./cwd/x",
		"/proc/1/exe",
	} {
		if !magic(w) {
			t.Errorf("%q: not read as a directory of a process", w)
		}
	}
	for _, w := range []string{
		"/proc/cpuinfo",
		"/proc/self/status",
		"/proc//meminfo",
		"/proc/./self/status",
		"/procx/self/cwd/x",
	} {
		if magic(w) {
			t.Errorf("%q: read as a directory of a process", w)
		}
	}
}
