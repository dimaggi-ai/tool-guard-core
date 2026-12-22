package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// ProtectClass classifies why the protected-path floor flagged a tool call.
// Higher numeric rank means a stricter finding when aggregating across
// command segments, loop/assignment readings, and alias views.
type ProtectClass uint8

const (
	ProtectClassNone ProtectClass = iota
	// ProtectClassUnknown means no word names, matches, ancestors, or links a
	// protected path, and no scanner cap or check failure occurred — only an
	// unresolved shell word prevented proving the command safe.
	ProtectClassUnknown
	// ProtectClassCap means a scanner limit (words, directories, links, size)
	// stopped static analysis before proving safety.
	ProtectClassCap
	// ProtectClassLink means a symlink creation or traversal toward a
	// protected path or ancestor was detected.
	ProtectClassLink
	// ProtectClassPattern means a glob/wildcard pattern matched a protected
	// path or ancestor directory.
	ProtectClassPattern
	// ProtectClassAncestor means a directory above a protected path was
	// targeted by a mutating operation.
	ProtectClassAncestor
	// ProtectClassSelfModify means a tg subcommand that modifies the guard's
	// own installation was detected.
	ProtectClassSelfModify
	// ProtectClassDirect means a write-capable tool or shell command directly
	// targeted a protected path or a path inside one.
	ProtectClassDirect
	// ProtectClassCheckFailed means the protected-path check timed out,
	// panicked, or encountered an unreadable kernel path (/proc, /dev/fd).
	ProtectClassCheckFailed
)

func (c ProtectClass) String() string {
	switch c {
	case ProtectClassNone:
		return "none"
	case ProtectClassUnknown:
		return "unknown"
	case ProtectClassCap:
		return "cap"
	case ProtectClassLink:
		return "link"
	case ProtectClassPattern:
		return "pattern"
	case ProtectClassAncestor:
		return "ancestor"
	case ProtectClassSelfModify:
		return "self_modify"
	case ProtectClassDirect:
		return "direct"
	case ProtectClassCheckFailed:
		return "check_failed"
	default:
		return "unknown"
	}
}

// NonOverridable reports whether a finding of class c must remain a hard deny
// even when -protect-escalate is enabled. Only pure unresolved-word static
// uncertainty (ProtectClassUnknown) may be downgraded to ask under
// -protect-escalate; direct hits, ancestor mutations, matching globs, symlink
// violations, self-modification, scanner caps, and guard failures stay deny.
func (c ProtectClass) NonOverridable() bool {
	return c != ProtectClassNone && c != ProtectClassUnknown
}

// ProtectFinding is one structured finding from the protected-path floor.
type ProtectFinding struct {
	Class  ProtectClass
	Word   string
	Path   string
	Reason string
}

// ProtectReport holds all structured findings aggregated across every reading
// of one envelope evaluation.
type ProtectReport struct {
	Findings []ProtectFinding
	Complete bool
}

// Violated reports whether any protected-path finding was recorded.
func (r ProtectReport) Violated() bool {
	return len(r.Findings) > 0
}

// Strictest returns the highest-severity finding in the report (or a zero
// finding when Violated() is false).
func (r ProtectReport) Strictest() ProtectFinding {
	if len(r.Findings) == 0 {
		return ProtectFinding{}
	}
	best := r.Findings[0]
	for _, f := range r.Findings[1:] {
		if f.Class > best.Class {
			best = f
		}
	}
	return best
}

// EvaluateProtectedPaths evaluates env against protected write prefixes and
// returns a structured ProtectReport aggregated across all assignment/loop
// readings. A linear literal scan runs before scanner caps can short-circuit
// so cap padding or earlier weaker hits can never mask a direct protected-path
// target.
func EvaluateProtectedPaths(env *domain.ActionEnvelope, prefixes []string) ProtectReport {
	if env == nil || len(prefixes) == 0 {
		return ProtectReport{Complete: true}
	}
	defer checkScope()()

	ctx, cancel := context.WithTimeout(context.Background(), protectBudget)
	defer cancel()
	done := make(chan ProtectReport, 1)
	protectRunning.Add(1)
	go func() {
		defer protectRunning.Done()
		defer func() {
			if r := recover(); r != nil {
				done <- ProtectReport{
					Findings: []ProtectFinding{{
						Class:  ProtectClassCheckFailed,
						Reason: "protected path: the check failed, so the call is denied by -protect-paths",
					}},
				}
			}
		}()

		clean := expandPrefixes(prefixes)
		var findings []ProtectFinding
		complete := true

		checkOne := func(reading *domain.ActionEnvelope) {
			if ctx.Err() != nil {
				complete = false
				findings = append(findings, ProtectFinding{
					Class:  ProtectClassCheckFailed,
					Reason: fmt.Sprintf("protected path: the check did not end in %s, so the call is denied by -protect-paths", protectBudget),
				})
				return
			}
			params := parseParams(reading.Parameters)
			work := envelopeWorkDirs(reading, params)
			cmd := firstString(params, "command", "cmd")

			hit, rawReason := violatesProtectedPathsCtx(ctx, reading, prefixes)
			if !hit {
				return
			}
			if ctx.Err() != nil {
				complete = false
				findings = append(findings, ProtectFinding{
					Class:  ProtectClassCheckFailed,
					Reason: fmt.Sprintf("protected path: the check did not end in %s, so the call is denied by -protect-paths", protectBudget),
				})
				return
			}
			if cmd != "" && strings.HasPrefix(rawReason, shellTargetsPrefix) && strings.HasSuffix(rawReason, shellTargetsSuffix) {
				findings = append(findings, classifyShellProtectHit(rawReason, cmd, prefixes, work))
				return
			}
			findings = append(findings, classifyNonShellProtectHit(rawReason))
		}

		for _, reading := range assignReadingEnvelopes(env, prefixes) {
			if ctx.Err() != nil {
				complete = false
				findings = append(findings, ProtectFinding{
					Class:  ProtectClassCheckFailed,
					Reason: fmt.Sprintf("protected path: the check did not end in %s, so the call is denied by -protect-paths", protectBudget),
				})
				break
			}
			checkOne(reading)
			// Only stop early on a non-overridable concrete direct or guard
			// failure; weaker hits (ancestor, unknown, cap) must keep checking
			// remaining readings so a loop or multi-segment command cannot
			// mask a literal protected-path hit in a later reading.
			if len(findings) > 0 {
				last := findings[len(findings)-1].Class
				if last == ProtectClassDirect || last == ProtectClassSelfModify || last == ProtectClassCheckFailed {
					break
				}
			}
		}

		// If readings hit a weaker/capped class (ancestor, unknown, cap, etc.)
		// without already producing a concrete direct/self-modify/check-failed
		// finding, run the linear literal pre-scan on the raw shell command so
		// >64 ancestor spellings or long-command caps cannot mask a literal
		// direct protected-path target.
		if len(findings) > 0 {
			best := (ProtectReport{Findings: findings}).Strictest().Class
			if best < ProtectClassSelfModify {
				params := parseParams(env.Parameters)
				tool := strings.ToLower(strings.TrimSpace(env.ToolName))
				cmd := firstString(params, "command", "cmd")
				if cmd != "" && (isShellTool(tool) || (!isShellTool(tool) && strings.EqualFold(strings.TrimSpace(env.ToolGroup), "shell") && isFileWriteTool(tool))) {
					if f, ok := scanDirectProtectedTargets(cmd, prefixes, clean, envelopeWorkDirs(env, params)); ok {
						findings = append(findings, f)
					}
				}
			}
		}
		done <- ProtectReport{Findings: findings, Complete: complete}
	}()
	select {
	case rep := <-done:
		return rep
	case <-ctx.Done():
		return ProtectReport{
			Findings: []ProtectFinding{{
				Class:  ProtectClassCheckFailed,
				Reason: fmt.Sprintf("protected path: the check did not end in %s, so the call is denied by -protect-paths", protectBudget),
			}},
		}
	}
}

// EvaluateProtectedReadPaths wraps ViolatesProtectedReadPaths as a structured
// ProtectReport. Read-floor violations are always non-overridable direct hits
// (or check failures on timeout/panic).
func EvaluateProtectedReadPaths(env *domain.ActionEnvelope, prefixes []string) ProtectReport {
	hit, reason := ViolatesProtectedReadPaths(env, prefixes)
	if !hit {
		return ProtectReport{Complete: true}
	}
	cls := ProtectClassDirect
	if strings.Contains(reason, "the check did not end") || strings.Contains(reason, "the check failed") {
		cls = ProtectClassCheckFailed
	}
	return ProtectReport{
		Findings: []ProtectFinding{{Class: cls, Reason: reason}},
		Complete: cls != ProtectClassCheckFailed,
	}
}

// scanDirectProtectedTargets performs a bounded linear scan over raw
// whitespace/operator-delimited tokens of cmd looking for any literal word
// that is or is inside a protected prefix, independent of fragment/base caps.
// Only fires when the command is not purely read-only (shellOnlyReads).
func scanDirectProtectedTargets(cmd string, rawPrefixes, cleanPrefixes, work []string) (ProtectFinding, bool) {
	if len(cleanPrefixes) == 0 || cmd == "" {
		return ProtectFinding{}, false
	}
	type prot struct {
		shown string
		forms []string
	}
	prots := make([]prot, 0, len(rawPrefixes))
	for _, p := range rawPrefixes {
		if p = strings.TrimSpace(p); p != "" {
			prots = append(prots, prot{filepath.Clean(p), expandPrefixes([]string{p})})
		}
	}
	if len(prots) == 0 {
		return ProtectFinding{}, false
	}

	// Build a linear token scan without the maxShellFragments cap so padding a
	// command with >64 ancestor directories or long noise cannot skip a direct
	// literal protected path at the end of the command.
	plain := shellPlainText(cmd)
	home, _ := shellHomeDir()
	// Check explicit absolute / home-prefixed literal tokens first.
	const maxLinearTokens = 16384
	checked := 0
	for _, rawTok := range strings.FieldsFunc(plain, isShellSplit) {
		checked++
		if checked > maxLinearTokens {
			break
		}
		tok := strings.Trim(rawTok, `"'`)
		if tok == "" || strings.ContainsAny(tok, "*?[") {
			continue
		}
		// Strip common option=VALUE prefix (e.g., of=/protected/x, --output=/protected/x).
		cands := []string{tok}
		if eq := strings.IndexByte(tok, '='); eq >= 0 && eq+1 < len(tok) {
			cands = append(cands, strings.Trim(tok[eq+1:], `"'`))
		}
		for _, w := range cands {
			if w == "" || strings.ContainsAny(w, "*?[") {
				continue
			}
			forms := []string{w}
			if home != "" && (w == "~" || strings.HasPrefix(w, "~/")) {
				forms = append(forms, strings.TrimRight(home, "/")+w[1:])
			}
			if !strings.HasPrefix(w, "/") && !strings.HasPrefix(w, "~") && !windowsVolumeWord(w) {
				for _, wd := range work {
					if wd != "" {
						forms = append(forms, strings.TrimRight(wd, "/")+"/"+w)
					}
				}
			}
			for _, form := range forms {
				if !(strings.HasPrefix(form, "/") || windowsVolumeWord(form)) {
					continue
				}
				for _, p := range prots {
					if hit, _ := matchLiteralPath(form, p.forms); hit {
						if shellOnlyReads(cmd, 0) {
							return ProtectFinding{}, false
						}
						reason := shellHitReasonText(w, form, "is inside or is", p.shown, p.forms)
						return ProtectFinding{
							Class:  ProtectClassDirect,
							Word:   shortRaw(w),
							Path:   p.shown,
							Reason: reason,
						}, true
					}
				}
			}
		}
	}
	return ProtectFinding{}, false
}

func classifyNonShellProtectHit(reason string) ProtectFinding {
	switch {
	case strings.Contains(reason, "the check did not end"),
		strings.Contains(reason, "the check failed"),
		strings.Contains(reason, "(directory not known)"):
		return ProtectFinding{Class: ProtectClassCheckFailed, Reason: reason}
	default:
		return ProtectFinding{Class: ProtectClassDirect, Reason: reason}
	}
}

func classifyShellProtectHit(rawReason, cmd string, prefixes, work []string) ProtectFinding {
	detail := strings.TrimSuffix(strings.TrimPrefix(rawReason, shellTargetsPrefix), shellTargetsSuffix)
	if _, tgCmd, ok := strings.Cut(detail, tgSelfDetailPrefix); ok {
		return ProtectFinding{
			Class:  ProtectClassSelfModify,
			Word:   shortRaw(tgCmd),
			Reason: tgSelfReason(tgCmd, prefixes),
		}
	}
	if strings.Contains(detail, "check time limit reached") {
		return ProtectFinding{
			Class:  ProtectClassCheckFailed,
			Reason: fmt.Sprintf("protected path: the check did not end in %s, so the call is denied by -protect-paths", protectBudget),
		}
	}
	if strings.Contains(detail, "a link to a protected path") || strings.Contains(detail, "a link that the same command makes") {
		explained := shellHitReason(cmd, prefixes, work, detail)
		cls := ProtectClassLink
		if strings.Contains(explained, " is protected path ") || strings.Contains(explained, " is inside protected path ") {
			cls = ProtectClassDirect
		}
		return ProtectFinding{Class: cls, Reason: explained}
	}
	if strings.Contains(detail, "more words than the check reads") ||
		strings.Contains(detail, "more directories than the check reads") ||
		strings.Contains(detail, "more links than the check reads") ||
		strings.Contains(detail, "too large to check") {
		explained := shellHitReason(cmd, prefixes, work, detail)
		cls := ProtectClassCap
		if strings.Contains(explained, " is protected path ") || strings.Contains(explained, " is inside protected path ") {
			cls = ProtectClassDirect
		}
		return ProtectFinding{Class: cls, Reason: explained}
	}

	explained, cls, word, path := shellHitFinding(cmd, prefixes, work, detail)
	if cls == ProtectClassUnknown {
		if anc, ok := scanAssignedProtectedAncestor(cmd, prefixes, work); ok {
			return anc
		}
	}
	return ProtectFinding{Class: cls, Word: word, Path: path, Reason: explained}
}

// scanAssignedProtectedAncestor detects an explicit shell variable assignment
// (`VAR=/path/above/protected`) when a shell command failed on an unresolved
// word. Such commands cannot be downgraded as pure ProtectClassUnknown because
// the command explicitly names a protected path's ancestor in an assignment
// (for example `O=/home/u/.claude; echo x > $O/settings.json`).
func scanAssignedProtectedAncestor(cmd string, rawPrefixes, work []string) (ProtectFinding, bool) {
	type prot struct {
		shown string
		forms []string
	}
	prots := make([]prot, 0, len(rawPrefixes))
	for _, p := range rawPrefixes {
		if p = strings.TrimSpace(p); p != "" {
			prots = append(prots, prot{filepath.Clean(p), expandPrefixes([]string{p})})
		}
	}
	if len(prots) == 0 {
		return ProtectFinding{}, false
	}
	home, _ := shellHomeDir()
	for _, rawTok := range strings.FieldsFunc(shellPlainText(cmd), isShellSplit) {
		eq := strings.IndexByte(rawTok, '=')
		if eq <= 0 || eq+1 >= len(rawTok) {
			continue
		}
		name := rawTok[:eq]
		val := strings.Trim(rawTok[eq+1:], `"'`)
		if val == "" || strings.ContainsAny(val, "*?[") {
			continue
		}
		// Require a valid shell variable identifier on the LHS.
		validIdent := true
		for i := 0; i < len(name); i++ {
			c := name[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (i > 0 && c >= '0' && c <= '9')) {
				validIdent = false
				break
			}
		}
		if !validIdent {
			continue
		}
		forms := []string{val}
		if home != "" && (val == "~" || strings.HasPrefix(val, "~/")) {
			forms = append(forms, strings.TrimRight(home, "/")+val[1:])
		}
		if !strings.HasPrefix(val, "/") && !strings.HasPrefix(val, "~") && !windowsVolumeWord(val) {
			for _, wd := range work {
				if wd != "" {
					forms = append(forms, strings.TrimRight(wd, "/")+"/"+val)
				}
			}
		}
		for _, form := range forms {
			if !(strings.HasPrefix(form, "/") || windowsVolumeWord(form)) {
				continue
			}
			for _, p := range prots {
				if hit, _ := aboveProtected(form, p.forms); hit {
					reason := shellHitReasonText(val, form, "is a directory above", p.shown, p.forms)
					return ProtectFinding{
						Class:  ProtectClassAncestor,
						Word:   shortRaw(val),
						Path:   p.shown,
						Reason: reason,
					}, true
				}
			}
		}
	}
	return ProtectFinding{}, false
}
