package engine

import (
	"fmt"
	"path/filepath"
	"strings"
)

// shellTargetsPrefix and shellTargetsSuffix frame the reason the live check
// and the frozen floor give for a shell command: "protected path: shell
// command targets X denied by -protect-paths". X is whatever the check that
// fired returned: a word, a program name, a whole substitution or a
// description. shellHitReason replaces it.
const (
	shellTargetsPrefix = "protected path: shell command targets "
	shellTargetsSuffix = " denied by -protect-paths"
)

// maxExplainWords bounds the words shellHitReason reads. It runs only after
// a deny, inside the time budget of ViolatesProtectedPaths.
const maxExplainWords = 4096

// shellHitReason is the reason for a shell command that the protected-path
// check denies. It names the protected path that was reached and the word of
// the command that reaches it, read the way the check reads words: without
// quotes, with $HOME and ~ as the home directory, with brace lists expanded,
// and a relative word also under the directories the command changes to and
// the directory the call runs in (work). The relation is one of: the word is
// the protected path, is inside it, is a directory above it, or is a pattern
// that matches it.
//
// When no word names a protected path, the deny came from a word the check
// cannot read (an unresolved expansion, a directory it does not know, a
// command larger than it reads). The reason then says so, quotes what the
// check reported, and lists the protected paths, so it does not read as if
// that text were a protected path.
func shellHitReason(cmd string, prefixes, work []string, detail string) string {
	type protected struct {
		shown string
		forms []string
	}
	var prots []protected
	for _, p := range prefixes {
		if strings.TrimSpace(p) == "" {
			continue
		}
		prots = append(prots, protected{filepath.Clean(strings.TrimSpace(p)), expandPrefixes([]string{p})})
	}
	if len(prots) == 0 {
		return shellTargetsPrefix + detail + shellTargetsSuffix
	}

	toks := tokenizeShellZsh(cmd)
	frags, homeAlts, over := shellFragments(cmd)
	clean := expandPrefixes(prefixes)
	var bases []string
	if !over {
		bases = protectedBases(toks, frags, homeAlts, work, clean)
	}
	progs := map[string]bool{}
	for _, seg := range splitShellSegments(toks) {
		if words := stripCommandPrefix(commandWords(seg)); len(words) > 0 && !words[0].unresolved {
			progs[words[0].value] = true
		}
	}
	// The word the check reported comes first: when it names a protected
	// path it is the right answer.
	words := []string{}
	if d := strings.TrimSpace(detail); d != "" && !strings.ContainsAny(d, " \t\n") {
		words = append(words, strings.Trim(d, `"'`))
	}
	for _, t := range toks {
		if t.kind == tokWord && !t.unresolved && strings.ContainsAny(t.value, " \t") {
			words = append(words, t.value)
		}
	}
	words = append(words, frags...)
	if len(words) > maxExplainWords {
		words = words[:maxExplainWords]
	}

	type relation struct {
		name  string
		match func(form string, forms []string) bool
	}
	relations := []relation{
		{"is inside or is", func(form string, forms []string) bool {
			hit, _ := matchLiteralPath(form, forms)
			return hit && !strings.ContainsAny(form, "*?[")
		}},
		{"is a directory above", func(form string, forms []string) bool {
			hit, _ := aboveProtected(form, forms)
			return hit && !strings.ContainsAny(form, "*?[")
		}},
		{"is a pattern that matches", func(form string, forms []string) bool {
			if hit, _ := globTouchesProtected(form, false, forms); hit {
				return true
			}
			hit, _ := globTouchesProtected(form, true, forms)
			return hit
		}},
	}
	for _, rel := range relations {
		// Absolute words first, then relative words under the directories
		// the command changes to and the call runs in. A program name is
		// read under them only as the exact protected path, as the name
		// rule does: with the working directory inside a protected one,
		// every program name would otherwise count.
		for pass := 0; pass < 2; pass++ {
			for _, w := range words {
				forms := fragmentForms(w, bases, homeAlts)
				for i, form := range forms {
					relative := i > 0 || !(strings.HasPrefix(form, "/") || strings.HasPrefix(form, "~") || windowsVolumeWord(form))
					if (pass == 0) == relative {
						continue
					}
					for _, p := range prots {
						if !rel.match(form, p.forms) {
							continue
						}
						if relative && progs[w] && !equalsProtected(form, p.forms) {
							continue
						}
						return shellHitReasonText(w, form, rel.name, p.shown, p.forms)
					}
				}
			}
		}
	}

	shown := make([]string, 0, len(prots))
	for _, p := range prots {
		shown = append(shown, p.shown)
	}
	return fmt.Sprintf("protected path: no word of the shell command names a protected path, but the check cannot rule one out: %s (protected paths: %s); denied by -protect-paths",
		shellHitDetail(detail), strings.Join(shown, ", "))
}

// shellHitReasonText writes the reason for one word that reaches one
// protected path.
func shellHitReasonText(word, form, rel, prefix string, forms []string) string {
	if rel == "is inside or is" {
		rel = "is inside"
		if equalsProtected(form, forms) {
			rel = "is"
		}
	}
	read := ""
	if form != word {
		read = fmt.Sprintf(" (read as %s)", shortRaw(form))
	}
	return fmt.Sprintf("protected path: shell command word %q%s %s protected path %s, denied by -protect-paths", shortRaw(word), read, rel, prefix)
}

// shellHitDetail quotes a word the check could not read, and leaves a
// description as it is.
func shellHitDetail(detail string) string {
	d := strings.TrimSpace(strings.ReplaceAll(detail, string(rune(shellUnresolvedMark)), "$…"))
	if d == "" {
		return "the check gave no word"
	}
	if strings.HasPrefix(d, "a ") || strings.HasPrefix(d, "an ") {
		return d
	}
	return fmt.Sprintf("it cannot read the word %q", shortRaw(strings.Trim(d, `"'`)))
}

// explainShellReason replaces the "targets X" reason of a shell command with
// shellHitReason. Any other reason is returned unchanged.
func explainShellReason(reason, cmd string, prefixes, work []string) string {
	if !strings.HasPrefix(reason, shellTargetsPrefix) || !strings.HasSuffix(reason, shellTargetsSuffix) || cmd == "" {
		return reason
	}
	detail := strings.TrimSuffix(strings.TrimPrefix(reason, shellTargetsPrefix), shellTargetsSuffix)
	if _, tgCmd, ok := strings.Cut(detail, tgSelfDetailPrefix); ok {
		return tgSelfReason(tgCmd, prefixes)
	}
	return shellHitReason(cmd, prefixes, work, detail)
}

// tgSelfReason is the reason of a hit of the tg rule (protect_tg_self.go):
// the command runs a tg subcommand that writes the guard's install.
func tgSelfReason(tgCmd string, prefixes []string) string {
	shown := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		if p = strings.TrimSpace(p); p != "" {
			shown = append(shown, filepath.Clean(p))
		}
	}
	tgCmd = strings.ReplaceAll(tgCmd, string(rune(shellUnresolvedMark)), "$…")
	return fmt.Sprintf("protected path: shell command runs %q, a tg command that changes the guard's own install (protected paths: %s); the user runs it from their own terminal; denied by -protect-paths",
		shortRaw(tgCmd), strings.Join(shown, ", "))
}
