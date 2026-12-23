package engine

import (
	"strings"
)

// guardZshPatternValue reports whether a word of the command reads the value
// of an expansion the guard cannot read as a zsh file pattern. zsh does that
// for $~v and ${~v} outside double quotes, and for every unquoted expansion
// once GLOB_SUBST is on (setopt globsubst, emulate sh or ksh). A pattern can
// end in glob qualifiers, and the e and + qualifiers run code: with
// v='*(e:rm -rf /:)', `echo $~v` removes the tree. The value is not in the
// command, so the command is not allow.
func guardZshPatternValue(toks []shellToken, text string) bool {
	subst := zshGlobSubstOn(text)
	for _, t := range toks {
		if t.kind != tokWord || !t.unresolved {
			continue
		}
		if subst || zshTildeExpansion(t.raw) {
			return true
		}
	}
	return false
}

// zshGlobSubstOn reports whether the text may turn on GLOB_SUBST. zsh reads
// option names without case and underscores, so glob_subst, GLOBSUBST and
// GlobSubst all count; emulate sh and emulate ksh turn it on as well.
func zshGlobSubstOn(text string) bool {
	norm := strings.ToLower(strings.ReplaceAll(text, "_", ""))
	return strings.Contains(norm, "globsubst") || zshEmulateShRe.MatchString(text)
}

var zshEmulateShRe = lazyRegexp(`(^|[\s;&|(){}])emulate\s+(-\S+\s+)*["']?(sh|ksh)\b`)

// zshTildeExpansion reports whether raw holds $~name or ${~...} (the "~"
// may stand among the other flags, as in $=~v) outside quotes. Inside double
// quotes zsh does not read the value as a pattern.
func zshTildeExpansion(raw string) bool {
	double := false
	for i := 0; i < len(raw); i++ {
		if !double {
			if next, ok := skipShellQuote(raw, i); ok {
				i = next - 1
				continue
			}
		}
		c := raw[i]
		switch {
		case c == '\\' && i+1 < len(raw):
			i++
		case c == '"':
			double = !double
		case c == '$' && !double:
			j := i + 1
			if j < len(raw) && raw[j] == '{' {
				j++
			}
			for k := j; k < len(raw) && isZshParamFlag(raw[k]); k++ {
				if raw[k] == '~' {
					return true
				}
			}
		}
	}
	return false
}
