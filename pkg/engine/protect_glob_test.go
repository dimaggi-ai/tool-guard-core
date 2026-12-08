package engine

import "testing"

// A word that holds '[' but does not hold a bracket expression is a literal in
// the shell, and path.Match refuses it with ErrBadPattern. It must not be read
// as a pattern that matches every path: that denied ordinary commands such as
// python3 -c "subprocess.run(['cat', '/etc/hostname'])".
func TestGlobTouchesProtectedUnmatchedBracketIsLiteral(t *testing.T) {
	prefixes := []string{"/protected"}
	literals := []string{
		"[cat,",
		"['cat',",
		"subprocess.run(['cat',",
		"args=[TG,hook,-policy-dir,",
		"x[:300]", // one bracket expression, but no path
	}
	for _, l := range literals {
		if hit, why := globTouchesProtected(l, true, prefixes); hit {
			t.Errorf("globTouchesProtected(%q, ancestors) = true (%q), want false", l, why)
		}
	}
	// Genuine globs still reach the protected path, as ancestor and as target.
	globs := []string{
		"/protected/f*",
		"/protec*ed/f",
		"/protected/*",
	}
	for _, l := range globs {
		if hit, _ := globTouchesProtected(l, true, prefixes); !hit {
			t.Errorf("globTouchesProtected(%q) = false, want a hit on /protected", l)
		}
	}
	if hit, _ := globTouchesProtected("/protec*", true, prefixes); !hit {
		t.Error("/protec* with ancestors must reach the protected path")
	}
}

func TestEscapeUnmatchedBrackets(t *testing.T) {
	for in, want := range map[string]string{
		"[cat,":       `\[cat,`,
		"[abc]":       "[abc]",
		"[abc]x[":     `[abc]x\[`,
		"[[:alpha:]]": "[[:alpha:]]",
		"plain":       "plain",
	} {
		if got := escapeUnmatchedBrackets(in); got != want {
			t.Errorf("escapeUnmatchedBrackets(%q) = %q, want %q", in, got, want)
		}
	}
}
