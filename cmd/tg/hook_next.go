package main

import (
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// A deny or ask reason has two parts the agent and the user can act on: what
// the guard found in this call, and one next step. The guard already writes
// the first part (the shell reader, the protected-path check, the hook's own
// failure paths); hookNextSteps adds the second, once, at the point where the
// hook writes its answer (emitHookDecisionDialect). The rule that fired stays
// in the reason as "(rule ID)" and in full in the audit record.

// hookNextSteps maps a finding to its next step. The first entry with a
// marker that occurs in the reason wins, so a narrower finding comes before a
// wider one that shares its words. An empty next step marks a reason that
// already says what to do.
var hookNextSteps = []struct {
	markers []string
	next    string
}{
	// Protected paths and the guard's own install.
	{[]string{"changes the guard's own install"}, ""},
	{[]string{"cannot rule one out"}, "do not retry it as written: write each path out in full, without variables or patterns, or ask the user to run it."},
	{[]string{"did not end in"}, "split the work into shorter commands, or ask the user to run it."},
	{[]string{"could not check this call", "failed internally", "could not read/parse the tool call", "could not parse its command-line flags", "check failed", "supervisor:"},
		"do not retry the same call. The user runs tg status claude, or tg lint -policy FILE, to find what is broken."},
	{[]string{"denied by -protect-read-path"}, "leave this path unread, or ask the user for the part you need."},
	{[]string{"denied by -protect-path"}, "leave this path alone, or ask the user to make the change from their own terminal."},
	// Shell findings, from the most to the least specific.
	{[]string{"environment variables sent off the machine"}, "do not send environment variables; if a request needs one value, ask the user for it."},
	{[]string{"download or a decoder", "downloaded or decoded"}, "save the download to a file and read it; the user runs it after reading it."},
	{[]string{"force-push to a protected branch"}, "push to a new branch and open a pull request."},
	{[]string{"push to a protected branch"}, "push a feature branch and open a pull request, unless this push is intended."},
	{[]string{"does not name its branch"}, "name the remote and the branch, as in git push origin my-branch."},
	{[]string{"names a ref the guard cannot read"}, "name the refs in full, without variables or --stdin, or ask the user to run it."},
	{[]string{"force-push rewrites", "deletes remote refs"}, "approve only if nobody else relies on the remote history."},
	{[]string{"git reset --hard", "git clean -f", "git branch -D", "rewrites history", "deletes a ref"}, "commit or stash the work first, unless losing it is intended."},
	{[]string{"disk or memory device", "writes to the device", "formats or repartitions", "overwrites a device"}, "the user runs disk and device commands from their own terminal."},
	{[]string{"a system or home directory"}, "name the exact files or subdirectories to remove."},
	{[]string{"wrote a hook or the configuration of the repository"}, "approve only if you know what the hook or setting runs; git runs it on this and later calls."},
	{[]string{"pipes text into a shell"}, "run the commands directly instead of piping text into a shell, or ask the user to run it."},
	{[]string{"from a directory the command names"}, "approve only if you know what the programs in that directory do."},
	{[]string{"splits its words at an IFS value"}, "write the words out with spaces between them, without $IFS, or ask the user to run it."},
	{[]string{"does not know which program runs"}, "write the program name out in full, or ask the user to run it."},
	{[]string{"expands as shell text"}, "give the prompt or completion setting literal text, or ask the user to run it."},
	{[]string{"cannot read", "more shells than", "more functions than", "more programs than"}, "write the command out in full, with literal program names and paths, or ask the user to run it."},
	{[]string{"recursive delete outside", "rm under xargs", "removes every match", "destroys file contents"}, "approve only if these files can be lost. Deletes inside build and temporary directories do not ask."},
	{[]string{"stops the machine"}, "approve only if this machine should stop now."},
}

// hookNextStepMark separates a reason from its next step.
const hookNextStepMark = " Next: "

// hookNextStep is the next step for a reason, and whether the reason names a
// known finding at all.
func hookNextStep(reason string) (string, bool) {
	for _, e := range hookNextSteps {
		for _, m := range e.markers {
			if strings.Contains(reason, m) {
				return e.next, true
			}
		}
	}
	return "", false
}

// withNextStep appends the next step of a deny or ask reason. A reason that
// already has one, or that names no known finding, is returned unchanged, so
// the call is safe on any reason and on its own output. The step goes after
// the first line: later lines (the files a publish scan found, the alias
// limit) are detail.
func withNextStep(reason string) string {
	if strings.Contains(reason, hookNextStepMark) {
		return reason
	}
	first, rest, multi := strings.Cut(reason, "\n")
	next, ok := hookNextStep(first)
	if !ok || next == "" {
		return reason
	}
	out := strings.TrimRight(first, " .") + "." + hookNextStepMark + next
	if multi {
		out += "\n" + rest
	}
	return out
}

// hookFailCauseMax bounds the cause a failure reason quotes. A policy load
// error can quote a whole YAML line.
const hookFailCauseMax = 240

// hookFailCause is a cause for a failure reason: one line, bounded.
func hookFailCause(cause string) string {
	cause = strings.Join(strings.Fields(cause), " ")
	if cause == "" {
		return "no cause given"
	}
	if r := []rune(cause); len(r) > hookFailCauseMax {
		cause = string(r[:hookFailCauseMax]) + "…"
	}
	return cause
}

// commandFindingPrefix starts the detail of a command_classify match.
const commandFindingPrefix = "command_classify: "

// findingReason is the reason for a rule whose matched condition is a guard
// finding: what the guard found in this call and the rule id, in place of
// the rule's citation, which describes every shape the rule covers ("Remote
// code piped into a shell, deletion of a system or home directory, ..."). A
// rule whose detail is not a known finding keeps its citation.
func findingReason(results []domain.RuleResult, c domain.Citation) (string, bool) {
	for _, rr := range results {
		if !rr.Matched || rr.Citation != c {
			continue
		}
		detail := strings.TrimSpace(rr.Details)
		if !strings.HasPrefix(detail, commandFindingPrefix) {
			continue
		}
		finding := strings.TrimPrefix(detail, commandFindingPrefix)
		if _, ok := hookNextStep(finding); !ok {
			continue
		}
		return "Tool Guard: " + strings.TrimRight(finding, " .") + " (rule " + rr.RuleID + ")", true
	}
	return "", false
}
