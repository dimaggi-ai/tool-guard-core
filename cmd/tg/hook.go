package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"iter"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/dimaggi-ai/tool-guard-core/internal/jsoncheck"
	"github.com/dimaggi-ai/tool-guard-core/internal/shelltool"
	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
	"github.com/dimaggi-ai/tool-guard-core/pkg/engine"
	"github.com/dimaggi-ai/tool-guard-core/pkg/policyload"
	"sort"
)

// cmdHook is a first-class PreToolUse guard for coding agents (Claude Code,
// Codex, Antigravity). It replaces the hand-rolled jq shell adapters in
// examples/coding-agent-guard/hooks with one binary that speaks the hook
// JSON contract directly.
//
// Contract:
//
//	stdin  : {"tool_name":"Bash","tool_input":{"command":"...","file_path":"...","path":"..."}}
//	stdout : {"hookSpecificOutput":{"hookEventName":"PreToolUse",
//	          "permissionDecision":"deny|ask|allow","permissionDecisionReason":"..."}}
//	exit   : ALWAYS 0 — a PreToolUse hook signals via JSON, never via exit code.
//
// Decision mapping (on the engine's action_taken, not its decision — the
// two differ in shadow mode): `denied` → deny, `escalated` → ask,
// everything else (including `allowed_shadow`) → allow.
//
// Fail-closed by default for the tools that can change something: on an
// internal error (policy load failure, eval panic) a tool in the shell,
// filesystem_writes or network_egress group gets deny, and so does a payload
// the hook cannot attribute to a tool (unparseable stdin). A read-only tool
// still gets allow, so a broken policy file cannot stop the operator from
// reading it. -fail-closed denies every tool on error; -fail-closed-tools and
// -fail-closed-groups replace the default set; -fail-open restores the
// pre-0.9.0 behaviour (allow on every error). Shadow mode never denies, so the
// default does not apply there.
//
// -protect-paths / -protect-self apply the SAME unconditional protected-path
// deny that tg-proxy applies, BEFORE policy evaluation. A policy cannot turn
// it off (the point: the agent can edit the policy, but not these flags).
func cmdHook(args []string) int {
	// The process answers one call and exits: the checks of the call read
	// one view of the file system, each path looked up once.
	engine.RememberFileLookups()
	// hookChildArg is internal: only the supervisor passes it.
	if len(args) > 0 && args[0] == hookChildArg {
		return runHook(args[1:], os.Stdin, os.Stdout)
	}
	if hookDispatchRequested(args) {
		return superviseHook(os.Stdin, os.Stdout, os.Stderr, hookSuperviseTimeout, hookChildCommand(args), args...)
	}
	return runHook(args, os.Stdin, os.Stdout)
}

// hookCallBudget is the time one hook call may take, from reading the input
// to the decision. A call that does not end in it is denied. It is less than
// hookSuperviseTimeout, so with -dispatch the child gives this deny before
// its parent stops waiting. A test replaces it.
var hookCallBudget = 9 * time.Second

// hookGate passes the decision of a hook call to stdout, unless the call ran
// past hookCallBudget: then the deny of runHook was written, and the late
// decision and its audit record are dropped. written is set when the
// decision of the call is written, so that runHook does not write a second
// one when its timer fires before the call has returned.
//
// The other fields let runHook answer a call that ran past the budget as the
// call itself would have: in its dialect, and with an audit record. The call
// sets them, under mu, as it learns them.
type hookGate struct {
	mu        sync.Mutex
	out       io.Writer
	abandoned bool
	written   bool
	// deadline is when runHook stops waiting; zero when nothing waits.
	deadline time.Time
	dialect  string
	agy      string // -antigravity-escalation
	auditLog hookAuditLog
	agentID  string
	// env is a copy of the call's envelope, nil until the input is read.
	env *domain.ActionEnvelope
}

// set updates the fields runHook needs to answer a call that ran past the
// budget.
func (g *hookGate) set(f func(g *hookGate)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	f(g)
}

// runHook is the testable inner implementation of cmdHook. It accepts an
// explicit stdin reader and stdout writer so unit tests can drive it without
// spawning a process. cmdHook is the thin public entry point that passes
// os.Stdin / os.Stdout.
//
// The whole call has one deadline, hookCallBudget. Past it the call is
// denied. The evaluation is left to end on its own; its decision is not
// written.
func runHook(args []string, stdin io.Reader, stdout io.Writer) int {
	g := &hookGate{out: stdout, deadline: time.Now().Add(hookCallBudget), dialect: argsHookDialect(args), agy: "force_ask"}
	done := make(chan int, 1)
	go func() { done <- runHookCall(args, stdin, g) }()
	timer := time.NewTimer(hookCallBudget)
	defer timer.Stop()
	select {
	case code := <-done:
		return code
	case <-timer.C:
	}
	// A decision being written now is written in full; then this one is
	// not needed.
	g.mu.Lock()
	defer g.mu.Unlock()
	select {
	case code := <-done:
		return code
	default:
	}
	if g.written {
		// The decision is written and the call is returning. runHookCall
		// returns 0 after it writes a decision.
		return 0
	}
	g.abandoned = true
	reason := fmt.Sprintf("Tool Guard hook: the check did not end in %s, so the call is denied", hookCallBudget)
	emitHookDecisionDialect(stdout, g.dialect, g.agy, "deny", reason)
	if g.auditLog.path != "" {
		// The deny is written first: an audit write that is slow must not
		// hold the answer. The record is best effort, as for any call
		// without -dispatch.
		env := g.env
		if env == nil {
			env = hookEnvelope("", hookInput{}, g.agentID)
		}
		g.auditLog.writtenAfterDecision(g.deadline).appendBestEffort(os.Stderr, env, nil, nil, "deny", reason)
	}
	return 0
}

// hookReviewerMargin is the time left for the hook after the escalation
// reviewer is stopped: the decision and its audit record are written in it.
const hookReviewerMargin = 500 * time.Millisecond

// hookReviewerTimeout is the time limit of one -escalation-reviewer call:
// the flag value, cut so the reviewer is stopped (with the programs it
// started) before the budget of the call ends. Past the budget the hook
// process exits, and a reviewer still running would be left behind.
func hookReviewerTimeout(flagVal time.Duration, g *hookGate) time.Duration {
	g.mu.Lock()
	deadline := g.deadline
	g.mu.Unlock()
	if deadline.IsZero() {
		return flagVal
	}
	if left := time.Until(deadline) - hookReviewerMargin; left < flagVal {
		return max(left, 0)
	}
	return flagVal
}

// runHookCall evaluates one hook call and writes its decision through g.
func runHookCall(args []string, stdin io.Reader, g *hookGate) int {
	// One decision: the protected paths are found on the file system once
	// for all the checks of the call, not once for each reading of each
	// parameter.
	defer engine.BeginCallScope()()
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // hooks stay quiet; we signal via JSON on stdout
	policyDir := fs.String("policy-dir", "", "directory of *.yaml/*.yml policies (mutually exclusive with -policy)")
	policyFile := fs.String("policy", "", "single policy YAML (mutually exclusive with -policy-dir)")
	modeStr := fs.String("mode", "enforcement", "shadow | enforcement")
	agentID := fs.String("agent-id", "coding-agent", "agent_id recorded on the synthesized envelope")
	failClosed := fs.Bool("fail-closed", false, "on internal error, emit deny for every tool")
	failOpen := fs.Bool("fail-open", false, "on internal error, emit allow for every tool (the default before 0.9.0). Without this flag and without a -fail-closed* flag, the hook fails closed for the groups shell, filesystem_writes and network_egress and for a payload it cannot parse. A -fail-closed* flag wins over -fail-open")
	failClosedTools := fs.String("fail-closed-tools", "", "comma list of tool names to fail CLOSED for on internal error (others fail open); -fail-closed, when also given, still denies every tool")
	failClosedGroups := fs.String("fail-closed-groups", "", "comma list of tool groups (shell, filesystem_writes, filesystem, network_egress) to fail CLOSED for on internal error; a tool name the hook does not recognise is in group shell. A tool fails closed when its name is in -fail-closed-tools OR its group is listed here. Any other group name is a flag error")
	escalateAs := fs.String("escalate-as", "ask", "how a policy escalation is returned to the harness: ask (default) | deny. Use deny for a harness measured to run a call the hook answered ask to, or for an unattended run where nobody can answer a prompt. Any other value is treated as deny")
	agyEscalation := fs.String("antigravity-escalation", "force_ask", "how an escalation is expressed to Antigravity: force_ask (default; the Antigravity hooks documentation says it prompts even where an \"Always Allow\" rule exists, which ask does not; not measured here) | ask (the harness's own value). Antigravity CLI 1.5.4 ran the call after either value when started with --dangerously-skip-permissions. See docs/support-matrix.md for the versions measured.")
	dialectStr := fs.String("dialect", "auto", "hook payload and output dialect: auto | claude | antigravity. auto reads the input shape")
	protectPaths := fs.String("protect-paths", "", "comma list of path prefixes; a write-capable tool targeting one is denied BEFORE policy eval, unconditionally")
	var protectPath repeatablePathFlag
	fs.Var(&protectPath, "protect-path", "path prefix denied before policy eval; repeat for multiple paths")
	protectSelf := fs.Bool("protect-self", false, "shorthand: also protect the policy dir/file and $HOME/.claude from writes")
	protectEscalate := fs.Bool("protect-escalate", false, "return unresolved-word protected-path hits as escalations (ask, honoring -escalate-as) with a Severity: high note, joining strictest-wins with read-floor and policy checks; direct, ancestor, pattern, link, self-modify, cap, and check-failure hits remain non-overridable deny")
	protectReadPaths := fs.String("protect-read-paths", "", "comma list of path prefixes; a file-read tool (read/grep/glob/ls…) or a shell command that NAMES one is denied BEFORE policy eval, unconditionally. Opt-in: -protect-path stays write-only so an existing install keeps its behaviour")
	var protectReadPath repeatablePathFlag
	fs.Var(&protectReadPath, "protect-read-path", "path prefix denied to reads as well as writes; repeat for multiple paths")
	auditLog := fs.String("audit-log", "", "append each hook decision to this SHA-256 hash-chained JSONL log (tamper-evident, verify with `tg verify`); empty disables")
	auditRotate := fs.Int64("audit-rotate-bytes", 0, "with -audit-log: before a record would make the log meet or exceed this many bytes, move it to the next numbered segment FILE.1, FILE.2, ... and start a new file, so each call checks only the current segment and its link to the previous one (tg verify still checks the whole set). 0 never rotates and checks the whole log on every call")
	auditRequired := fs.Bool("audit-required", false, "with -audit-log: write the audit record before the decision is output, and deny an allowed or asked call whose record cannot be written (full disk, no permission, a lock wait over 2s, a broken or pruned chain). A deny keeps its own reason. Without this flag a failed write is reported on stderr and the decision stands. Ignored in -mode shadow; requires -audit-log")
	unknownToolsDeny := fs.Bool("unknown-tools-deny", false, "deny any tool_name not declared in scope.tool_names of some loaded ENFORCEMENT policy (closes the tool-name-spoofing/new-tool-goes-ungoverned class); mirrors tg-proxy's -unknown-tools-deny")
	dispatch := fs.String("dispatch", "", "gh_read: after policy evaluation allows a shell tool call (a known shell tool name, or a tool in group shell with a command parameter), allow verified gh reads; validated literal pwd/ls return no decision in the claude dialect and ask in other dialects; everything else asks and every internal error denies")

	reviewer := fs.String("escalation-reviewer", "", "path of a program that may clear a policy escalation before the harness asks the user. Run directly (no shell) only for an escalated call, with the call as JSON on stdin; it prints {\"score\": <harm estimate 0..1>, \"model\": ..., \"prompt_version\": ..., \"prompt_sha256\": ...}. A score at or below -escalation-reviewer-max-score turns the escalation into an allow; any error keeps the escalation. The review is written into the call's audit record (deep_eval_result). See cmd/tg/hook_reviewer.go for the contract")
	reviewerMax := fs.Float64("escalation-reviewer-max-score", 0.10, "highest reviewer harm score that clears an escalation (0..1)")
	reviewerTimeout := fs.Duration("escalation-reviewer-timeout", 8*time.Second, "time limit for one -escalation-reviewer call; on timeout the escalation stands")
	publishScan := fs.Bool("publish-scan", true, "before a shell call that runs git add, git commit, git push, gh gist create|edit, gh release create|upload|edit or gh api --input, scan the content it would publish for keys in a known provider format and set parameters.publish_scan to the verdict (status, files, rule ids; never the key). false turns the scan off; a publish_scan parameter the agent sends is removed either way. See cmd/tg/hook_publish_scan.go")
	parseErr := fs.Parse(args)
	if parseErr == nil {
		parseErr = hookFlagError(fs, *policyDir, *policyFile, *failClosedGroups)
	}
	if parseErr == nil && *auditRequired && *auditLog == "" {
		parseErr = errors.New("-audit-required requires -audit-log")
	}
	if parseErr == nil && *auditRotate < 0 {
		parseErr = errors.New("-audit-rotate-bytes must be 0 or more")
	}
	if parseErr == nil && *auditRotate > 0 && *auditLog == "" {
		parseErr = errors.New("-audit-rotate-bytes requires -audit-log")
	}
	hookLog := hookAuditLog{path: *auditLog, rotateBytes: *auditRotate}
	// -audit-required writes the record before the decision is output, as
	// -dispatch does, so a failed write can still change the decision.
	// Shadow mode never denies, so the flag has no effect there.
	auditFirst := *auditRequired && *modeStr != "shadow"
	// Until input is decoded, auto has no known harness. Include both
	// contracts on early errors so either harness receives the decision.
	dialect := *dialectStr
	if dialect != dialectClaude && dialect != dialectAntigravity {
		dialect = dialectBoth
	}
	if parseErr == nil {
		g.set(func(g *hookGate) {
			g.dialect, g.agy, g.auditLog, g.agentID = dialect, *agyEscalation, hookLog, *agentID
		})
	}

	failTools := csvSet(*failClosedTools)
	failGroups := csvSet(*failClosedGroups)
	// No fail flag at all: fail closed for the groups that can change
	// something. A read stays open so a broken policy cannot lock the operator
	// out of the files needed to repair it.
	failClosedByDefault := false
	if !*failOpen && !*failClosed && len(failTools) == 0 && len(failGroups) == 0 && *modeStr != "shadow" {
		failGroups = map[string]bool{"shell": true, "filesystem_writes": true, "network_egress": true}
		failClosedByDefault = true
	}
	failGroupsFlag := "-fail-closed-groups"
	if failClosedByDefault {
		failGroupsFlag = "default; -fail-open turns this off"
	}
	dispatching := *dispatch != "" || hookDispatchRequested(args)
	var env *domain.ActionEnvelope
	auditPolicyHash, _ := policyload.PolicySetHash(nil)
	// review is the -escalation-reviewer outcome for this call, if it ran.
	var review *domain.DeepEvalRecord
	// Dispatch records the decision before output and denies on audit failure.
	// Other calls preserve the best-effort audit behavior.
	emitAudited := func(dec, reason string, result *domain.EvaluationResult) {
		g.mu.Lock()
		stop := g.abandoned || g.written
		g.mu.Unlock()
		if stop {
			// Past the budget runHook answered; a second decision (from
			// the recover below, after a panic that followed the first
			// one) is not written either.
			return
		}
		// The record that is written before the decision is written
		// without g.mu: a slow write (a queue at the audit lock, a long
		// chain to verify) must not stop runHook from denying the call at
		// the end of the budget. Only this goroutine writes the decision of
		// the call, so the check above stays true until the lock is taken
		// again below, unless runHook answered in the meantime.
		if dispatching && *auditLog != "" {
			auditEnv := env
			if auditEnv == nil {
				auditEnv = hookEnvelope("", hookInput{}, *agentID)
			}
			if err := hookLog.append(auditEnv, result, review, dec, reason, auditPolicyHash); err != nil {
				fmt.Fprintf(os.Stderr, "tg hook: audit append failed under -dispatch; denying: %v\n", err)
				dec, reason = "deny", "Tool Guard hook could not write its audit record; failing closed (-dispatch)"
			}
		} else if auditFirst && parseErr == nil && *auditLog != "" {
			auditEnv := env
			if auditEnv == nil {
				auditEnv = hookEnvelope("", hookInput{}, *agentID)
			}
			if err := hookLog.append(auditEnv, result, review, dec, reason, auditPolicyHash); err != nil {
				if dec == "deny" {
					fmt.Fprintf(os.Stderr, "tg hook: audit append failed under -audit-required; the call is denied anyway, record not written: %v\n", err)
				} else {
					fmt.Fprintf(os.Stderr, "tg hook: audit append failed under -audit-required; denying: %v\n", err)
					dec, reason = "deny", fmt.Sprintf("Tool Guard hook could not write its audit record to %s (%v), and -audit-required is set, so the call is denied. The operator must fix this outside the agent session: free disk space, fix the file permissions, or move a broken log aside (tg verify names the failing line); or remove -audit-required", *auditLog, err)
				}
			}
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.abandoned || g.written {
			return
		}
		emitHookDecisionDialect(g.out, dialect, *agyEscalation, dec, reason)
		g.written = true
		if !dispatching && !auditFirst && parseErr == nil && *auditLog != "" {
			// A call the hook could not read (malformed stdin, no
			// tool_name) is recorded too, under an empty tool name.
			auditEnv := env
			if auditEnv == nil {
				auditEnv = hookEnvelope("", hookInput{}, *agentID)
			}
			hookLog.writtenAfterDecision(g.deadline).appendBestEffort(os.Stderr, auditEnv, result, review, dec, reason, auditPolicyHash)
		}
	}
	// failDecide picks the on-error decision for a KNOWN tool name.
	// -fail-closed wins over -fail-closed-tools and -fail-closed-groups: a
	// list that does not name the tool must not turn the deny that
	// -fail-closed asks for into an allow.
	// cause says why the check could not run; the reason carries it, so the
	// user does not have to find the hook's stderr to learn it.
	failDecide := func(tool, cause string) (string, string) {
		cause = hookFailCause(cause)
		if dispatching {
			return "deny", fmt.Sprintf("Tool Guard could not check this call (%s); failing closed for tool %q (-dispatch)", cause, tool)
		}
		if *failClosed {
			return "deny", fmt.Sprintf("Tool Guard could not check this call (%s); failing closed (-fail-closed)", cause)
		}
		if len(failTools) > 0 || len(failGroups) > 0 {
			lt := strings.ToLower(tool)
			if failTools[lt] {
				return "deny", fmt.Sprintf("Tool Guard could not check this call (%s); failing closed for tool %q (-fail-closed-tools)", cause, tool)
			}
			if group := hookToolGroup(lt); failGroups[group] {
				return "deny", fmt.Sprintf("Tool Guard could not check this call (%s); failing closed for tool %q in group %q (%s)", cause, tool, group, failGroupsFlag)
			}
			return "allow", ""
		}
		return "allow", ""
	}
	// failUnattributable is the on-error decision when we CANNOT identify the
	// tool (unreadable / oversized / malformed stdin, dual toolCall+tool_name,
	// or missing tool_name). If ANY fail-closed mode is engaged OR any
	// protected path floor is configured, deny: an unattributable PreToolUse
	// payload cannot be proven non-destructive and must not bypass protected
	// paths even in -mode shadow or -fail-open.
	hasProtectedPaths := *protectSelf ||
		len(splitCSVPaths(*protectPaths)) > 0 ||
		len(protectPath) > 0 ||
		len(splitCSVPaths(*protectReadPaths)) > 0 ||
		len(protectReadPath) > 0
	failUnattributable := func(why string) (string, string) {
		if dispatching || *failClosed || len(failTools) > 0 || len(failGroups) > 0 {
			return "deny", fmt.Sprintf("Tool Guard hook could not read/parse the tool call (%s); failing closed (fail-closed engaged)", why)
		}
		if hasProtectedPaths {
			return "deny", fmt.Sprintf("Tool Guard hook could not read/parse the tool call (%s); protected paths are configured, so failing closed", why)
		}
		return "allow", ""
	}
	// A panic outside evalHook (publish scan, envelope set, reviewer,
	// dispatch, audit) must still give a decision: without one the hook
	// exits 2 with an empty stdout, which a harness can read as allow. If
	// the supervisor is skipped, nothing else would turn it into a decision.
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		if dispatching {
			fmt.Fprintf(os.Stderr, "tg hook: panic under -dispatch; denying: %v\n", r)
			emitAudited("deny", "Tool Guard hook failed internally; failing closed (-dispatch)", nil)
			return
		}
		fmt.Fprintf(os.Stderr, "tg hook: internal panic: %v\n", r)
		d, reason := "deny", "Tool Guard hook failed internally; failing closed"
		switch {
		case parseErr != nil:
			// The flags could not be read; deny.
		case env != nil:
			d, reason = failDecide(env.ToolName, fmt.Sprintf("internal error: %v", r))
		default:
			d, reason = failUnattributable("internal panic")
		}
		emitAudited(d, reason, nil)
	}()

	if parseErr != nil {
		// A flag misconfiguration (or -h) can't be evaluated: the tool is not
		// known yet, so it is an unattributable error. -h prints a short
		// usage and is answered as any other flag error, so that an
		// argument list with -h never gives a harness an empty stdout, which
		// it reads as allow.
		if errors.Is(parseErr, flag.ErrHelp) {
			fmt.Fprint(os.Stderr, hookUsage)
		} else {
			fmt.Fprintf(os.Stderr, "tg hook: flag error: %v\n", parseErr)
		}
		// On a parse error the parsed flags cannot be trusted: Go's flag
		// package stops at the FIRST unrecognised flag, so a fail-closed flag
		// written after one was never parsed, and the hook would fail open on
		// the very error path the operator asked it to fail closed on. Scan
		// the raw argument list instead: a mistyped flag must not be able to
		// disarm fail-closed.
		dialect = argsHookDialect(args)
		g.set(func(g *hookGate) { g.dialect = dialect })
		if dispatching {
			emitAudited("deny", "Tool Guard hook could not parse its command-line flags (flag error); failing closed (-dispatch)", nil)
			return 0
		}
		if argsRequestFailClosed(args) {
			emitAudited("deny", "Tool Guard hook could not parse its command-line flags (flag error); a -fail-closed flag appears in the argument list, so failing closed", nil)
			return 0
		}
		// Protected paths are enforced in every mode, -mode shadow and
		// -fail-open included. A flag error must not turn that floor off:
		// with a protected path in the argument list, fail closed.
		if argsNameProtectedPaths(args) {
			emitAudited("deny", "Tool Guard hook could not parse its command-line flags (flag error); a protected-path flag appears in the argument list, so failing closed", nil)
			return 0
		}
		// Same raw scan for the two ways to ask for allow-on-error: a
		// -fail-open or a -mode shadow written after the bad flag was never
		// parsed either. Only an unambiguous request counts.
		if argsRequestFailOpen(fs, args) {
			emitAudited("allow", "", nil)
			return 0
		}
		emitAudited("deny", "Tool Guard hook could not parse its command-line flags (flag parse error); failing closed (default; -fail-open turns this off)", nil)
		return 0
	}
	// The dispatcher replaces the default allow for Bash, so it is only
	// meaningful when decisions are enforced.
	if dispatching && (*dispatch != "gh_read" || *modeStr != "enforcement") {
		emitAudited("deny", "Tool Guard hook -dispatch requires the value gh_read and -mode enforcement; failing closed", nil)
		return 0
	}

	// Cap stdin (a PreToolUse payload is small; an oversized one is either a
	// bug or an attempt to exhaust memory) and surface read errors instead of
	// silently treating a partial read as valid.
	const maxHookStdin = 1 << 20 // 1 MiB
	raw, rerr := io.ReadAll(io.LimitReader(stdin, maxHookStdin+1))
	if rerr != nil {
		d, reason := failUnattributable("stdin read error")
		emitAudited(d, reason, nil)
		return 0
	}
	if len(raw) > maxHookStdin {
		d, reason := failUnattributable("oversized stdin")
		emitAudited(d, reason, nil)
		return 0
	}

	// A key written twice in one object ({"command":"rm -rf /","command":
	// "echo ok"}) is read by encoding/json as its last value; a harness that
	// keeps the first value runs another call than the one checked. Which
	// one the harness keeps is not known, so the call is denied in every
	// mode.
	if err := hookDuplicateKey(raw); err != nil && json.Valid(raw) {
		emitAudited("deny", fmt.Sprintf("Tool Guard hook: the tool call holds %v; which value the harness uses is not known, so the call is denied", err), nil)
		return 0
	}

	var in hookInput
	if err := json.Unmarshal(raw, &in); err != nil {
		// Unparseable stdin: we don't know the tool. Fail closed if any
		// fail-closed mode is engaged (can't prove it's non-destructive),
		// else fail open.
		d, reason := failUnattributable("malformed JSON")
		emitAudited(d, reason, nil)
		return 0
	}

	// Antigravity dialect: a toolCall object instead of tool_name/tool_input.
	// Decoded here so every downstream stage (tool group, protected paths,
	// policy conditions, audit) sees one canonical envelope.
	if in.ToolCall != nil {
		if rawIn := bytes.TrimSpace(in.ToolInput); strings.TrimSpace(in.ToolName) != "" || (len(rawIn) > 0 && string(rawIn) != "null") {
			// Two tool calls in one payload: which one the harness runs
			// is not known. Keep dialect (dialectBoth under auto) so either
			// harness contract reads the decision.
			d, reason := failUnattributable("the payload holds a toolCall object and tool_name or tool_input")
			emitAudited(d, reason, nil)
			return 0
		}
		in.ToolName = in.ToolCall.Name
		in.ToolInput = in.ToolCall.Args
	}

	dialect = resolveHookDialect(*dialectStr, in.ToolCall != nil)
	g.set(func(g *hookGate) { g.dialect = dialect })

	tool := strings.ToLower(strings.TrimSpace(in.ToolName))
	if tool == "" {
		// No usable tool_name. The payload is not in the PreToolUse shape this
		// hook understands — another harness's hook contract, or an empty
		// object. Defaulting it to "bash" invented an identity for a call we
		// cannot see and let it be evaluated as a shell command, so it goes
		// down the same unattributable path as malformed input.
		d, reason := failUnattributable("no tool_name field; payload format not recognised")
		emitAudited(d, reason, nil)
		return 0
	}

	env = hookEnvelope(tool, in, *agentID)
	// A copy, so that a record runHook writes past the budget does not read
	// the envelope while this call still changes it.
	envCopy := *env
	envCopy.Parameters = append(json.RawMessage(nil), env.Parameters...)
	g.set(func(g *hookGate) { g.env = &envCopy })
	// The publish-content scan writes its verdict into the base parameters
	// HERE, before newHookEnvelopeSet builds the alias variants below from
	// env.Parameters: every variant copies those parameters, so each one
	// carries the same publish_scan and none carries a value the agent sent
	// (attachPublishScan removes it, with the scan on or off). Attached
	// after the set is built, the verdict would reach the base envelope only,
	// and a variant could be evaluated without it.
	publishVerdict := attachPublishScan(env, in.Cwd, *publishScan)
	// Alias families (Path/path/file_path, Content/text/content,
	// CommandLine/script/command) can carry more than one distinct value in a
	// single call, and which one a harness will act on is not knowable from the
	// payload. Canonicalising one value and parking the rest on keys no policy
	// reads produced allow decisions for a protected path and for a credential,
	// measured 2026-11-09. So every candidate is evaluated, and the strictest
	// decision wins: the guard does not have to know which spelling the harness
	// honours, because all of them are checked.
	//
	// An apply_patch call holds its files in the patch text. Each file gets
	// an envelope with a path parameter (newHookEnvelopeSet). The envelopes
	// are built one at a time as they are checked, and each check stops at
	// the first deny.
	envs, patchDeny := newHookEnvelopeSet(env, env.Parameters, in.Cwd)
	truncatedVariants := envs.truncated

	// A tool input that is not an object, or a command that is not a
	// string (or a string array for apply_patch), cannot be evaluated. Before,
	// such a call got an empty parameter object and was allowed. Only Bash
	// goes on to the dispatch with such a command, as in 22ed838: another
	// shell tool is denied here, as that version denied it.
	if why := hookInputMalformed(in); why != "" && !(dispatching && tool == "bash" && dispatchCommandMalformed(in, tool)) {
		if d, reason := failDecide(tool, why); d == "deny" {
			emitAudited(d, reason, nil)
			return 0
		}
	}

	// ── Protected paths (Feature B) — BEFORE policy eval ──
	// All non-overridable findings (Direct, SelfModify, Ancestor, Pattern,
	// Link, Cap, CheckFailed, patchDeny, and read-floor hits) always deny.
	// Only pure unresolved-word uncertainty (ProtectClassUnknown) becomes an
	// ask under -protect-escalate, and it NEVER returns early: read-floor and
	// policy evaluation still run, and the strictest verdict (deny > ask > allow)
	// wins across all stages.
	protectList := append(splitCSVPaths(*protectPaths), protectPath...)
	if *protectSelf {
		protectList = append(selfProtectPaths(*policyDir, *policyFile), protectList...)
	}
	var floorRules []domain.RuleResult
	floorDec := ""
	floorReason := ""
	makeFloorResult := func(dec, reason string, rules []domain.RuleResult) *domain.EvaluationResult {
		d, a := hookDecisionToDomain(dec)
		copied := append([]domain.RuleResult(nil), rules...)
		return &domain.EvaluationResult{
			Decision:           d,
			ActionTaken:        a,
			DecisionReason:     reason,
			RulesEvaluated:     len(copied),
			RulesTriggered:     len(copied),
			RuleResults:        copied,
			AppliedRuleResults: copied,
		}
	}
	if patchDeny != "" {
		reason := "Tool Guard: " + patchDeny
		floorRules = append(floorRules, domain.RuleResult{
			RuleID:   "core/protect-paths",
			RuleName: "Protected write path floor",
			PolicyID: "core/operator-floor",
			Matched:  true,
			Effect:   domain.EffectDeny,
			Severity: "high",
			Details:  "class=check_failed",
		})
		emitAudited("deny", reason, makeFloorResult("deny", reason, floorRules))
		return 0
	}
	var strictestWrite engine.ProtectFinding
	for e := range envs.protectViews() {
		view := withHarnessCwd(e, in.Cwd)
		rep := engine.EvaluateProtectedPaths(view, protectList)
		if !rep.Violated() {
			continue
		}
		f := rep.Strictest()
		if f.Class > strictestWrite.Class {
			strictestWrite = f
		}
		if f.Class == engine.ProtectClassDirect || f.Class == engine.ProtectClassSelfModify || f.Class == engine.ProtectClassCheckFailed {
			break
		}
	}
	if strictestWrite.Class != engine.ProtectClassNone {
		effect := domain.EffectDeny
		if *protectEscalate && !strictestWrite.Class.NonOverridable() {
			effect = domain.EffectEscalate
			floorDec = "ask"
			floorReason = withProtectSeverity(strictestWrite.Reason)
		} else {
			floorDec = "deny"
			floorReason = strictestWrite.Reason
		}
		floorRules = append(floorRules, domain.RuleResult{
			RuleID:   "core/protect-paths",
			RuleName: "Protected write path floor",
			PolicyID: "core/operator-floor",
			Matched:  true,
			Effect:   effect,
			Severity: "high",
			Details:  "class=" + strictestWrite.Class.String(),
		})
	}

	// ── Protected READ paths — always non-overridable deny, and still evaluated
	// even when write-floor produced an ask under -protect-escalate.
	readProtectList := append(splitCSVPaths(*protectReadPaths), protectReadPath...)
	if len(readProtectList) > 0 && floorDec != "deny" {
		for e := range envs.protectViews() {
			view := withHarnessCwd(e, in.Cwd)
			rep := engine.EvaluateProtectedReadPaths(view, readProtectList)
			if rep.Violated() {
				f := rep.Strictest()
				floorDec = "deny"
				floorReason = f.Reason
				floorRules = append(floorRules, domain.RuleResult{
					RuleID:   "core/protect-read-paths",
					RuleName: "Protected read path floor",
					PolicyID: "core/operator-floor",
					Matched:  true,
					Effect:   domain.EffectDeny,
					Severity: "high",
					Details:  "class=" + f.Class.String(),
				})
				break
			}
		}
	}
	if floorDec == "deny" {
		emitAudited("deny", floorReason, makeFloorResult("deny", floorReason, floorRules))
		return 0
	}

	// A policy source is required to evaluate. Missing one is an operator
	// config error, not a runtime error — treat it as internal-error so the
	// fail-open/closed policy applies. (Protected paths above still ran.)
	if *policyDir == "" && *policyFile == "" {
		d, reason := failDecide(tool, "the hook has no -policy or -policy-dir")
		if d == "allow" && floorDec == "ask" {
			d, reason = floorDec, floorReason
			d, reason = applyEscalateAs(*escalateAs, d, reason)
			emitAudited(d, reason, makeFloorResult(d, reason, floorRules))
			return 0
		}
		if len(floorRules) > 0 {
			emitAudited(d, reason, makeFloorResult(d, reason, floorRules))
			return 0
		}
		emitAudited(d, reason, nil)
		return 0
	}

	mode := domain.PolicyModeEnforcement
	if *modeStr == "shadow" {
		mode = domain.PolicyModeShadow
	}

	// The judge input key exists only to hash judged inputs into the audit
	// record, so it is read only when there is an audit log. A key that
	// cannot be read leaves the records without an input hash; it does not
	// change a decision.
	var judgeSecret []byte
	if *auditLog != "" {
		var kerr error
		if judgeSecret, kerr = loadOrCreateJudgeSecret(*auditLog); kerr != nil {
			fmt.Fprintf(os.Stderr, "tg hook: judge input key unavailable, judge records carry no input hash: %v\n", kerr)
		}
	}

	dec, reason, result, auditPolicyHash := evalHook(*policyDir, *policyFile, env, envs.all(), truncatedVariants, mode, failDecide, *unknownToolsDeny, judgeSecret)
	if dec == "deny" && publishVerdict != nil && len(publishVerdict.Findings) > 0 && publishScanRuleMatched(result) {
		// A policy reason is the citation text and cannot hold a field
		// value, so the hook names the files and rules itself.
		reason = strings.TrimRight(reason, "\n") + "\n" + publishScanReason(publishVerdict)
	}
	if dispatching && dispatchShellTool(env) && dec == "allow" {
		dec, reason = dispatchBashEnvelopes(envs.all(), truncatedVariants)
		if dec == hookNoDecision && dialect != dialectClaude {
			dec, reason = "ask", "Tool Guard dispatch: this dialect requires an explicit decision for an unrelated command"
		}
		result = dispatchedResult(result, dec, reason)
	}
	if truncatedVariants {
		// Say so in the answer the operator and the model see: a decision that
		// sampled only part of the candidate set must not read as complete.
		reason = strings.TrimRight(reason, "\n") + fmt.Sprintf(
			"\n(parameter-spelling limit: more than %d distinct alias values, so not every spelling could be evaluated)",
			maxHookParamVariants)
	}
	if *reviewer != "" && dec == "ask" && !dispatching && mode == domain.PolicyModeEnforcement {
		switch {
		case math.IsNaN(*reviewerMax) || *reviewerMax < 0 || *reviewerMax > 1:
			fmt.Fprintf(os.Stderr, "tg hook: -escalation-reviewer-max-score %v is outside 0..1; the escalation stands\n", *reviewerMax)
			review = skippedReview(0, "max_score_out_of_range")
		case truncatedVariants || countEnvelopes(envs.all()) != 1:
			// The engine judged several spellings or files of this call and
			// the reviewer would see only one of them.
			review = skippedReview(*reviewerMax, "multiple_parameter_variants")
		default:
			review = runEscalationReviewer(*reviewer, hookReviewerTimeout(*reviewerTimeout, g), *reviewerMax, env, result, reason)
		}
		dec, reason, result = applyReview(review, dec, reason, result)
	}
	// Strictest-wins join across protected-path floor and policy/dispatch
	// stages (deny > ask > allow), preserving synthetic floor RuleResults.
	if len(floorRules) > 0 {
		if result == nil {
			result = makeFloorResult(dec, reason, floorRules)
		} else {
			r := *result
			r.RuleResults = append(append([]domain.RuleResult(nil), floorRules...), r.RuleResults...)
			r.AppliedRuleResults = append(append([]domain.RuleResult(nil), floorRules...), r.AppliedRuleResults...)
			r.RulesEvaluated += len(floorRules)
			r.RulesTriggered += len(floorRules)
			result = &r
		}
		if floorDec == "ask" && dec != "deny" {
			if dec != "ask" {
				dec = "ask"
				reason = floorReason
			}
			r := *result
			if r.Decision != domain.DecisionDenied {
				r.Decision = domain.DecisionEscalated
			}
			if r.ActionTaken != domain.ActionDenied {
				r.ActionTaken = domain.ActionEscalated
			}
			r.DecisionReason = reason
			result = &r
		}
	}
	if *escalateAs != "ask" && *escalateAs != "deny" {
		fmt.Fprintf(os.Stderr, "tg hook: -escalate-as %q is not ask or deny; treating it as deny\n", *escalateAs)
	}
	before := dec
	dec, reason = applyEscalateAs(*escalateAs, dec, reason)
	if before == "ask" && dec == "deny" && result != nil {
		// The reason names the rule that escalated, as the engine's
		// reason does ("Escalated by: [escalate-git]").
		if er := strings.TrimSpace(result.DecisionReason); er != "" && !strings.Contains(reason, er) {
			reason = strings.TrimRight(reason, "\n. ") + ". " + er
		}
		// The harness got a deny, so the audit record says the call was
		// denied. Decision keeps the engine's escalation.
		r := *result
		r.ActionTaken = domain.ActionDenied
		r.DecisionReason = reason
		result = &r
	}
	emitAudited(dec, reason, result)
	return 0
}

// dispatchShellTool reports whether -dispatch reads the tool as a shell
// command. It shares one predicate with the protected-path check in the
// engine (internal/shelltool) and adds the group test: a shell tool name the
// hook does not know (run_terminal_cmd, execute_command, ...) lands in the
// "shell" group via hookToolGroup, and it is dispatched when its input has a
// command parameter (command, cmd, CommandLine, ...). Every unknown tool name
// lands in that group, so a tool without such a parameter (Glob, Grep, Task,
// TodoWrite, WebSearch, an MCP tool) is not dispatched and keeps the
// decision of the policy.
func dispatchShellTool(env *domain.ActionEnvelope) bool {
	if shelltool.Is(env.ToolName) {
		return true
	}
	if env.ToolGroup != "shell" {
		return false
	}
	var params map[string]json.RawMessage
	if json.Unmarshal(env.Parameters, &params) != nil {
		return false
	}
	for k := range params {
		if commandAliasNames[normParamName(k)] {
			return true
		}
	}
	return false
}

// hookNoDecision is the decision value for a proven unrelated command. The
// hook writes no permissionDecision, so the client's own permission rules
// apply. The audit record keeps the engine result with this reason.
const hookNoDecision = ""

// dispatchCommandMalformed permits the dispatcher to ask about an invalid
// command value. Malformed values in other parameter families still deny.
// A command given as a JSON ARRAY is not such a value: apply_patch is the one
// tool whose command may be a string array, so for any other tool an array
// command stays malformed and keeps its deny under -dispatch.
func dispatchCommandMalformed(in hookInput, tool string) bool {
	var params map[string]json.RawMessage
	if json.Unmarshal(in.ToolInput, &params) != nil || params == nil {
		return false
	}
	isPatch := strings.EqualFold(strings.TrimSpace(tool), "apply_patch")
	invalid := false
	for key, value := range params {
		if commandAliasNames[normParamName(key)] {
			if !isPatch && bytes.HasPrefix(bytes.TrimSpace(value), []byte("[")) {
				return false
			}
			var command string
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) || json.Unmarshal(value, &command) != nil {
				invalid = true
			}
			delete(params, key)
		}
	}
	in.ToolInput, _ = json.Marshal(params)
	return invalid && hookInputMalformed(in) == ""
}

// dispatchBashEnvelopes checks every alias candidate. An ask outranks no
// decision, which outranks allow. An incomplete candidate set always asks.
func dispatchBashEnvelopes(envs iter.Seq[*domain.ActionEnvelope], truncated bool) (string, string) {
	if truncated {
		return "ask", "Tool Guard dispatch: command alias candidates are incomplete"
	}
	decision, reason, n := "allow", "", 0
	for env := range envs {
		n++
		d, why := dispatchBash(env)
		if d == "ask" {
			return d, why
		}
		if d == hookNoDecision || decision == "allow" {
			decision, reason = d, why
		}
	}
	if n == 0 {
		return "ask", "Tool Guard dispatch: command alias candidates are incomplete"
	}
	return decision, reason
}

// dispatchedResult returns a copy of the engine result that records the
// dispatcher's outcome: an ask is recorded as escalated, and every outcome
// carries the dispatch reason. Rule results and citations are unchanged.
func dispatchedResult(result *domain.EvaluationResult, dec, reason string) *domain.EvaluationResult {
	if result == nil {
		return nil
	}
	r := *result
	if dec == "ask" {
		r.Decision, r.ActionTaken = domain.DecisionEscalated, domain.ActionEscalated
	}
	r.DecisionReason = reason
	return &r
}

// dispatchBash runs only after protected paths and every loaded enforcing
// rule allowed the call. Verified reads allow, proven unrelated commands get
// no decision, and everything else asks.
func dispatchBash(env *domain.ActionEnvelope) (string, string) {
	var params map[string]interface{}
	cmd, ok := "", false
	if json.Unmarshal(env.Parameters, &params) == nil {
		cmd, ok = params["command"].(string)
	}
	if !ok {
		return "ask", "Tool Guard dispatch: command is missing or not a string"
	}
	switch class, why := engine.ClassifyCommand(cmd); class {
	case engine.CommandVerifiedRead:
		return "allow", "Tool Guard dispatch: " + why
	case engine.CommandProvenUnrelated:
		return hookNoDecision, "Tool Guard dispatch: " + why + "; no decision, client permissions apply"
	default:
		return "ask", "Tool Guard dispatch: " + why
	}
}

// evalHook loads the policy set and evaluates env, recovering from any panic
// so the hook can never crash the agent. On load failure or panic it returns
// the fail-open/closed decision for env.ToolName.
// evalHook decides one tool call. env is the call; envs yields the envelopes
// to evaluate (the call, one copy per alias candidate, the files of a patch);
// the strictest decision across all of them wins, and aliasLimitTruncated says
// the candidate list was cut off by the reviewable limit, which must escalate
// rather than allow.
func evalHook(policyDir, policyFile string, env *domain.ActionEnvelope, envs iter.Seq[*domain.ActionEnvelope], aliasLimitTruncated bool, mode domain.PolicyMode, failDecide func(tool, cause string) (string, string), unknownToolsDeny bool, judgeSecret []byte) (dec string, reason string, result *domain.EvaluationResult, policySetHash string) {
	policySetHash, _ = policyload.PolicySetHash(nil)
	defer func() {
		if r := recover(); r != nil {
			dec, reason = failDecide(env.ToolName, fmt.Sprintf("internal error: %v", r))
			result = nil
		}
	}()

	policies, err := loadPolicySet(policyDir, policyFile)
	if err != nil || len(policies) == 0 {
		// Say so on stderr, always: in the default fail-open configuration
		// this branch means NO policy is enforced for this call, and with
		// strict decoding a single stale field in one file fails the whole
		// set. A silent allow here turns a working deny into nothing on
		// upgrade; Claude Code surfaces hook stderr, so the operator at
		// least sees why.
		if err != nil {
			fmt.Fprintf(os.Stderr, "tg hook: policy load failed — no policy enforced for this call: %v\n", err)
		} else {
			fmt.Fprintln(os.Stderr, "tg hook: no policies loaded — no policy enforced for this call")
		}
		// The error goes to stderr only: it can quote policy text, and the
		// agent must not read the policy through the reason.
		cause := "no policy loaded"
		if err != nil {
			cause = "the policy did not load"
		}
		dec, reason = failDecide(env.ToolName, cause)
		return dec, reason, nil, policySetHash
	}
	policySetHash, err = policyload.PolicySetHash(policies)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tg hook: policy-set hash failed — no policy enforced for this call: %v\n", err)
		dec, reason = failDecide(env.ToolName, "the policy set could not be hashed")
		return dec, reason, nil, policySetHash
	}

	// Tool-name spoof guard, evaluated BEFORE the engine call so a denied
	// unknown tool never needs the engine to have matched anything — same
	// ordering and semantics as tg-proxy's -unknown-tools-deny (see
	// engine.ToolNameKnown's doc comment for why shadow-mode policies don't
	// count). Closes the coverage gap where tg-proxy had this gate and tg
	// hook — the actual coding-agent enforcement point — did not.
	if unknownToolsDeny && !engine.ToolNameKnown(env.ToolName, policies) {
		return "deny", fmt.Sprintf("tool_name %q is not declared in scope.tool_names of any loaded ENFORCEMENT policy (-unknown-tools-deny)", env.ToolName), nil, policySetHash
	}

	engine.SetJudgeInputKey(deriveJudgeInputKey(judgeSecret, policySetHash))
	result = evaluateHookEnvelopes(env, envs, policies, mode)
	if aliasLimitTruncated {
		// More distinct parameter spellings than the reviewable limit: the
		// strictest decision found so far is permissive, and an unexamined
		// spelling could be the harmful one. Hold it for a human instead of
		// pretending the sampled set was the whole truth.
		if rankHookAction(result.ActionTaken) < rankHookAction(domain.ActionEscalated) {
			// The candidate set was cut off and the strictest decision found is
			// still permissive: an unexamined spelling could be the harmful one,
			// so hold it for a human rather than report allow.
			result.ActionTaken = domain.ActionEscalated
			result.Decision = domain.DecisionEscalated
		}
	}
	// Branches on ActionTaken (what actually happened), NOT Decision (what
	// would have happened). In shadow mode the engine reports
	// Decision=denied/escalated alongside ActionTaken=allowed_shadow — the
	// call is never actually meant to be blocked. Switching on Decision
	// here made `tg hook -mode shadow` silently enforce every policy,
	// since a PreToolUse "deny" IS enforced by the calling agent regardless
	// of what the engine's own mode label says. Same bug class as the SDK's
	// decision-vs-action_taken fixes (see docs/REVIEW-PROCESS.md pillar 1)
	// — found here by an adversarial review pass that specifically went
	// looking for it after the SDK fixes landed.
	switch result.ActionTaken {
	case domain.ActionDenied:
		return "deny", hookReasonIn(result, policies), result, policySetHash
	case domain.ActionEscalated:
		return "ask", hookReasonIn(result, policies), result, policySetHash
	default:
		return "allow", "", result, policySetHash
	}
}

// applyEscalateAs returns an escalation as a denial when the operator asked
// for that with -escalate-as deny. Only the decision "ask" is converted, so an
// allow and a real deny pass through unchanged. Every value other than the
// literal "ask" converts: a mistyped value must not leave an escalation as a
// prompt that a harness may ignore. In the harness run of 2026-11-10, headless
// Codex CLI 0.166.0 did not run a call the hook answered ask to (3 of 3
// runs). The Codex wrapper of the example still defaults to deny.
func applyEscalateAs(flagVal, dec, reason string) (string, string) {
	if dec != "ask" || flagVal == "ask" {
		return dec, reason
	}
	if flagVal == "deny" {
		return "deny", "Escalation returned as a denial (-escalate-as deny): " + reason
	}
	return "deny", fmt.Sprintf("Escalation returned as a denial (-escalate-as %s treated as deny): %s", flagVal, reason)
}

// hookReason explains the applied action, not a stricter shadow-only raw
// decision. In a mixed set, AppliedPrimaryCitation names the rule that really
// blocked or escalated the call; PrimaryCitation may belong to telemetry.
func hookReason(r *domain.EvaluationResult) string {
	return hookReasonIn(r, nil)
}

// hookReasonIn is hookReason with the loaded policies, so a rule that cites
// legislation is explained by its own effect_config.suggested_response.
func hookReasonIn(r *domain.EvaluationResult, policies []domain.Policy) string {
	if s, ok := judgeReason(r); ok {
		return s
	}
	if r.AppliedPrimaryCitation != nil && r.AppliedPrimaryCitation.Excerpt != "" {
		return agentReason(r, r.AppliedRuleResults, *r.AppliedPrimaryCitation, policies)
	}
	if ((r.ActionTaken == domain.ActionDenied && r.Decision == domain.DecisionDenied) ||
		(r.ActionTaken == domain.ActionEscalated && r.Decision == domain.DecisionEscalated)) &&
		r.PrimaryCitation != nil && r.PrimaryCitation.Excerpt != "" {
		return agentReason(r, r.RuleResults, *r.PrimaryCitation, policies)
	}
	return r.DecisionReason
}

// ruleSuggestedResponse is the effect_config.suggested_response of the rule
// a result came from, found by policy id, version and rule id.
func ruleSuggestedResponse(policies []domain.Policy, rr domain.RuleResult) string {
	for _, p := range policies {
		if p.PolicyID != rr.PolicyID || p.Version != rr.PolicyVersion {
			continue
		}
		for _, rule := range p.Rules {
			if rule.RuleID == rr.RuleID {
				return strings.Join(strings.Fields(rule.EffectConfig.SuggestedResponse), " ")
			}
		}
	}
	return ""
}

// agentReason is the reason the agent reads for a rule that cites c. A rule
// matched by a guard finding is explained by that finding (findingReason).
// Otherwise it is the excerpt of the citation, unless the citation quotes legislation (a
// compliance mapping, such as the EU AI Act text the irreversibility floor
// cites): such text tells the agent nothing about its call, and it stays in
// the audit record only. The reason is then the rule id, the rule's own
// sentence (effect_config.suggested_response) and, after "Cause:", the
// detail of the matched condition (for the floor, the program the
// reversibility classifier could not place and the risk it saw). Without a
// suggested response the detail, or else the rule name, follows the rule id.
func agentReason(r *domain.EvaluationResult, results []domain.RuleResult, c domain.Citation, policies []domain.Policy) string {
	if s, ok := findingReason(results, c); ok {
		return s
	}
	if !citationQuotesLegislation(c) {
		return c.Excerpt
	}
	for _, rr := range results {
		if !rr.Matched || rr.Citation != c {
			continue
		}
		detail := strings.TrimSpace(rr.Details)
		if own := ruleSuggestedResponse(policies, rr); own != "" {
			if detail == "" {
				return rr.RuleID + ": " + own
			}
			return rr.RuleID + ": " + own + " Cause: " + detail
		}
		objection := detail
		if objection == "" {
			objection = strings.TrimSpace(r.SuggestedResponse)
		}
		if objection == "" {
			objection = rr.RuleName
		}
		return rr.RuleID + ": " + objection
	}
	if s := strings.TrimSpace(r.SuggestedResponse); s != "" {
		return s
	}
	return r.DecisionReason
}

// citationQuotesLegislation reports whether a citation quotes a law rather
// than a rule written for the agent: its document is a regulation (an id
// starting with EU-AI-ACT, a title naming a Regulation) or its section is an
// article of one.
func citationQuotesLegislation(c domain.Citation) bool {
	id := strings.ToUpper(strings.TrimSpace(c.DocumentID))
	return strings.HasPrefix(id, "EU-AI-ACT") ||
		strings.Contains(c.DocumentTitle, "Regulation (EU)") ||
		strings.HasPrefix(strings.TrimSpace(c.Section), "Article ")
}

// argsHookDialect reads explicit dialect flags even after a flag parse error.
// The last occurrence wins, as in flag.Parse. An absent, auto, invalid or
// missing value leaves the harness unknown and requires both contracts.
func argsHookDialect(args []string) string {
	dialect := dialectBoth
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			break
		}
		name, value, hasValue := strings.Cut(args[i], "=")
		if name != "-dialect" && name != "--dialect" {
			continue
		}
		if !hasValue && i+1 < len(args) {
			i++
			value = args[i]
		}
		dialect = dialectBoth
		if value == dialectClaude || value == dialectAntigravity {
			dialect = value
		}
	}
	return dialect
}

// hookFailClosedGroupNames are the groups hookToolGroup assigns; a
// -fail-closed-groups list may name only these.
var hookFailClosedGroupNames = map[string]bool{"shell": true, "filesystem_writes": true, "filesystem": true, "network_egress": true}

// hookFlagError returns the errors that fs.Parse does not report. Go's flag
// package stops at the first word that is not a flag and returns no error, so
// `-fail-closed true -protect-path X` parsed as -fail-closed with every flag
// after "true" dropped. A word left after the flags, both -policy and
// -policy-dir, and a -fail-closed-groups name that is not a group (a misspelt
// name used to switch the default groups off) are errors.
func hookFlagError(fs *flag.FlagSet, policyDir, policyFile, failClosedGroups string) error {
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q: flags end there, and the flags after it are not read (give a boolean flag its value with =, as in -fail-closed=true)", fs.Arg(0))
	}
	if policyDir != "" && policyFile != "" {
		return errors.New("-policy and -policy-dir are mutually exclusive")
	}
	for name := range csvSet(failClosedGroups) {
		if !hookFailClosedGroupNames[name] {
			return fmt.Errorf("-fail-closed-groups: unknown group %q (known: filesystem, filesystem_writes, network_egress, shell)", name)
		}
	}
	return nil
}

// argsRequestFailClosed reports whether any fail-closed flag, or -dispatch,
// appears in the raw argument list, with a single or double dash and with or
// without "=". It exists for the flag-parse-error path only, where the parsed
// values cannot be trusted because Go stops parsing at the first unknown
// flag. It is broad on purpose: a word that only looks like such a flag
// (the value of another flag) also counts, and the answer is then deny.
func argsRequestFailClosed(args []string) bool {
	for _, a := range args {
		name := strings.TrimPrefix(strings.TrimPrefix(a, "--"), "-")
		if name == "" {
			continue
		}
		if i := strings.IndexByte(name, '='); i >= 0 {
			name = name[:i]
		}
		if name == "fail-closed" || name == "fail-closed-tools" || name == "fail-closed-groups" || name == "dispatch" || name == "audit-required" {
			return true
		}
	}
	return false
}

// argsNameProtectedPaths reports whether a protected-path flag
// (-protect-path, -protect-paths, -protect-read-path, -protect-read-paths,
// -protect-self) appears in the raw argument list, with a single or double
// dash and with or without "=". Like argsRequestFailClosed it serves the
// flag-parse-error path only and is broad on purpose.
func argsNameProtectedPaths(args []string) bool {
	for _, a := range args {
		name := strings.TrimPrefix(strings.TrimPrefix(a, "--"), "-")
		if name == a {
			continue
		}
		if i := strings.IndexByte(name, '='); i >= 0 {
			name = name[:i]
		}
		switch name {
		case "protect-path", "protect-paths", "protect-read-path", "protect-read-paths", "protect-self":
			return true
		}
	}
	return false
}

// argsRequestFailOpen reports whether the raw argument list asks for
// allow-on-error without doubt: -fail-open with a true value, or -mode
// shadow. Like argsRequestFailClosed it serves the flag-parse-error path
// only. It reads the list as the flag package would where it can: a boolean
// value is read with strconv.ParseBool, the value of a flag that takes one
// is skipped, "--" ends the flags, and the last occurrence wins. Where the
// reading is in doubt it does not count: a bare -fail-open followed by a word
// that is not a flag (-fail-open false), and a value that ParseBool does not
// accept. The word after a flag fs does not know is read as its value when
// it does not start with "-".
func argsRequestFailOpen(fs *flag.FlagSet, args []string) bool {
	isFlag := func(a string) bool { return len(a) > 1 && a[0] == '-' }
	failOpen, shadow := false, false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if !isFlag(a) {
			continue
		}
		name := strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-")
		if name == "" || name[0] == '-' || name[0] == '=' {
			continue
		}
		name, value, hasValue := strings.Cut(name, "=")
		f := fs.Lookup(name)
		isBool := false
		if f != nil {
			if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
				isBool = true
			}
		}
		if !hasValue && !isBool && i+1 < len(args) && (f != nil || !isFlag(args[i+1])) {
			i++
			value, hasValue = args[i], true
		}
		switch name {
		case "fail-open":
			switch {
			case hasValue:
				b, err := strconv.ParseBool(value)
				failOpen = err == nil && b
			case i+1 < len(args) && !isFlag(args[i+1]):
				// "-fail-open false": the flag package reads -fail-open
				// as true and stops at "false". Which was meant is not
				// known.
				failOpen = false
			default:
				failOpen = true
			}
		case "mode":
			shadow = hasValue && value == "shadow"
		}
	}
	return failOpen || shadow
}

// maxHookJSONDepth is the deepest nesting hookDuplicateKey reads; a deeper
// payload is an error.
const maxHookJSONDepth = jsoncheck.DefaultMaxDepth

// hookDuplicateKey returns an error when one object of the hook input holds
// a key two times, at any depth. In the top-level object and in toolCall,
// which encoding/json decodes into struct fields, two keys equal in another
// letter case (tool_name, Tool_Name) count too: both fill the same field.
func hookDuplicateKey(raw []byte) error {
	return jsoncheck.CheckDuplicateKeys(raw, jsoncheck.Options{
		MaxDepth: maxHookJSONDepth,
		FoldCase: func(path []string) bool {
			return len(path) == 0 || (len(path) == 1 && strings.EqualFold(path[0], "toolCall"))
		},
	})
}

// hookInput is the PreToolUse stdin object. tool_input is kept raw so the
// FULL parameter set (command, file_path, path, and any arrays / nested edit
// objects) flows into the envelope — cherry-picking three fields would let an
// array-of-paths write slip past protected-path checks.
type hookInput struct {
	ToolName  string          `json:"tool_name"`
	ToolInput json.RawMessage `json:"tool_input"`
	// Cwd is the working directory the harness reports for the call. Only
	// the apply_patch reading uses it, to place a relative path.
	Cwd string `json:"cwd"`

	// Antigravity CLI 1.5.3 sends a different shape entirely, captured from a
	// real install on 2026-11-09:
	//   {"toolCall":{"name":"write_file","args":{"Path":"...","Content":"..."}}}
	// Arg names are PascalCase. The web documentation names these
	// tools write_to_file / TargetFile; the shipped CLI emits write_file /
	// Path, which is why this comes from a capture and not from the docs.
	ToolCall *struct {
		Name string          `json:"name"`
		Args json.RawMessage `json:"args"`
	} `json:"toolCall"`
}

// UnmarshalJSON preserves the distinction between an absent typed field and
// JSON null, which encoding/json otherwise accepts as a zero string or pointer.
func (in *hookInput) UnmarshalJSON(raw []byte) error {
	type plain hookInput
	var decoded plain
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	for key, value := range fields {
		switch strings.ToLower(key) {
		case "tool_name", "cwd", "toolcall":
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return fmt.Errorf("%s must not be null", key)
			}
		}
		if strings.EqualFold(key, "toolCall") {
			var call map[string]json.RawMessage
			if err := json.Unmarshal(value, &call); err != nil {
				return err
			}
			for name, v := range call {
				if strings.EqualFold(name, "name") && bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
					return fmt.Errorf("toolCall.name must not be null")
				}
			}
		}
	}
	*in = hookInput(decoded)
	return nil
}

// pathAliasNames and contentAliasNames are the parameter names harnesses use
// for the same two things a policy matches on: the file being written, and
// its new content. Matching is on the normalised name (case-folded, with
// '_', '-', ' ' and '.' removed), so TargetFile, target_file and filePath all
// normalise to "targetfile". This list is deliberately generic rather than a
// per-harness whitelist: it encodes naming style, not knowledge of any one
// vendor's schema, so it keeps working for a harness nobody has captured yet.
var pathAliasNames = map[string]bool{
	"path": true, "filepath": true, "file": true, "filename": true, "targetfile": true,
	"targetpath": true, "abspath": true, "absolutepath": true, "filetopatch": true,
}

// commandAliasNames covers shell tools that name the command string something
// other than "command". Antigravity CLI 1.5.3 emits "CommandLine" (captured
// 2026-11-09). Without this the shell classifier and the protected-path scan
// never see the command, so every such call escalates and no redirection is
// checked.
var commandAliasNames = map[string]bool{
	// "command" is here for a key in another letter case (Command, COMMAND).
	"command":     true,
	"commandline": true, "cmdline": true, "cmd": true, "script": true,
	"shellcommand": true, "commandstring": true, "terminalcommand": true,
	"bashcommand": true,
}

var contentAliasNames = map[string]bool{
	"contents": true, "text": true, "filecontent": true, "newcontent": true,
	"newstring": true, "content": true,
}

// normalizeHookParams adds the canonical parameter names policies match on
// (file_path, content) when the caller used a different name for the same
// thing, and only when the canonical name is absent. A payload that already
// carries file_path is returned untouched.
//
// Without this, a policy that matches parameters.file_path is inert against
// every harness that names the field differently, which is exactly the
// silently-uncovered-write CTO review D3 requires to be closed.
// When one alias family carries several DIFFERENT values, for example
// {"Path":"AGENTS.md","Filename":"plain.txt"}, every distinct value is exposed
// under a distinct canonical key rather than one of them being chosen. Random
// choice is not acceptable: the previous version ranged over a Go map, so
// identical calls got different results and identical bytes could be denied
// and allowed. Choosing by priority is unsafe in the other
// direction: if the policy-relevant value loses, a write to a protected file
// rides in under an innocuous alias. Keys are visited in sorted order, and
// candidates land on `file_path` then `path` then `target_file` (only keys not
// already present), all of which the shipped policies already match.
func normalizeHookParams(raw json.RawMessage) json.RawMessage {
	var m map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &m) != nil || len(m) == 0 {
		return raw
	}
	norm := func(k string) string {
		var b strings.Builder
		for _, r := range k {
			switch r {
			case '_', '-', ' ', '.':
			default:
				b.WriteRune(unicode.ToLower(r))
			}
		}
		return b.String()
	}
	// Sorted by literal key name, so both the candidate order and the
	// ambiguity report never depend on Go map iteration order.
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// Free canonical keys a policy already matches, in the order candidates
	// take them. Never overwrites a key the caller sent.
	freeKeys := map[string][]string{
		"file_path": {"file_path", "path", "target_file", "file_path_2", "file_path_3"},
		"content":   {"content", "text", "file_content", "content_2", "content_3"},
		"command":   {"command", "cmd", "command_line", "command_2", "command_3"},
	}
	addAlias := func(target string, aliases map[string]bool) {
		// The literal key, not the normalised one: a policy matches
		// parameters.content, so a payload carrying "Content" still needs the
		// canonical spelling added.
		if _, ok := m[target]; ok {
			return
		}
		// Candidate keys in sorted order, deduplicated by value so two aliases
		// naming the same file contribute one entry.
		type cand struct {
			key string
			val json.RawMessage
		}
		var cands []cand
		seenVal := map[string]bool{}
		for _, k := range keys {
			if !aliases[norm(k)] {
				continue
			}
			if seenVal[string(m[k])] {
				continue
			}
			seenVal[string(m[k])] = true
			cands = append(cands, cand{k, m[k]})
		}
		placed := 0
		for _, free := range freeKeys[target] {
			if placed >= len(cands) {
				break
			}
			if _, taken := m[free]; taken {
				continue
			}
			m[free] = cands[placed].val
			placed++
		}
	}
	addAlias("file_path", pathAliasNames)
	addAlias("content", contentAliasNames)
	addAlias("command", commandAliasNames)
	out, err := json.Marshal(m)
	if err != nil {
		return raw
	}
	return out
}

// hookEnvelope maps a PreToolUse object onto an ActionEnvelope, forwarding the
// entire tool_input as parameters. Falls back to an empty object when
// tool_input is absent or not a JSON object.
func hookEnvelope(tool string, in hookInput, agentID string) *domain.ActionEnvelope {
	return &domain.ActionEnvelope{
		EnvelopeID: fmt.Sprintf("hook-%d", time.Now().UnixNano()),
		Timestamp:  time.Now().UTC(),
		AgentID:    agentID,
		SessionID:  "tg-hook",
		OrgID:      "local",
		ToolName:   tool,
		ToolGroup:  hookToolGroup(tool),
		Cwd:        in.Cwd,
		Parameters: hookParams(in),
	}
}

// hookParams returns the parameter object the engine evaluates: the harness's
// tool input with alias families canonicalised. It is exported through
// hookEnvelope and used directly by the caller that builds alias variants, so
// variants start from the SAME object the base decision was made on. Starting
// them from the raw payload instead dropped the other family's canonical key and
// made the engine look at a call shape the harness never sends, which produced
// denials no real call would get.
func hookParams(in hookInput) json.RawMessage {
	params := json.RawMessage(`{}`)
	if len(in.ToolInput) > 0 {
		// Raw values: a number outside the float64 range, such as 1e999, does
		// not decode into an interface value, and one such number must not
		// drop the other parameters.
		var probe map[string]json.RawMessage
		if json.Unmarshal(in.ToolInput, &probe) == nil {
			params = normalizeHookParams(in.ToolInput)
		}
	}
	return params
}

// hookInputMalformed returns why the tool input cannot be evaluated, or "".
// It rejects non-object input and non-string values in typed alias families.
// Only apply_patch accepts a command array, and every element must be a string.
func hookInputMalformed(in hookInput) string {
	raw := bytes.TrimSpace(in.ToolInput)
	if len(raw) == 0 || string(raw) == "null" {
		return "the tool input is not a JSON object"
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "the tool input is not a JSON object"
	}
	for k, v := range obj {
		name := normParamName(k)
		isDirectory := name == "cwd" || name == "workdir" || name == "workingdir" || name == "workingdirectory"
		if commandAliasNames[name] || pathAliasNames[name] || contentAliasNames[name] || isDirectory {
			if k == "command" && strings.EqualFold(strings.TrimSpace(in.ToolName), "apply_patch") && bytes.HasPrefix(bytes.TrimSpace(v), []byte("[")) {
				var elements []json.RawMessage
				if json.Unmarshal(v, &elements) == nil {
					for _, element := range elements {
						var s string
						if bytes.Equal(bytes.TrimSpace(element), []byte("null")) || json.Unmarshal(element, &s) != nil {
							return fmt.Sprintf("the %s in the tool input is not a string array", k)
						}
					}
					continue
				}
			}
			var s string
			if bytes.Equal(bytes.TrimSpace(v), []byte("null")) || json.Unmarshal(v, &s) != nil {
				return fmt.Sprintf("the %s in the tool input is not a string", k)
			}
		}
	}
	return ""
}

// normParamName is a parameter name in lower case without "_", "-", "." and
// blanks, the form the alias lists are written in.
func normParamName(k string) string {
	var b strings.Builder
	for _, r := range k {
		switch r {
		case '_', '-', ' ', '.':
		default:
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

// withHarnessCwd returns the envelope for the protected-path check: a copy
// with the working directory the harness reports added as a parameter the
// check reads as a working directory ("cwd", or "_cwd", "__cwd", ... when the
// tool input has a "cwd" of its own). The check reads a relative path under
// every such directory, so a call is checked in the directory the harness
// runs it in and in the one its input names: Codex sends a real "workdir",
// and Claude Code ignores a "cwd" key in the tool input. The envelope is
// returned as it is when the harness reports no absolute directory or the
// input already names it.
func withHarnessCwd(e *domain.ActionEnvelope, cwd string) *domain.ActionEnvelope {
	if e == nil || !hookAbsPath(cwd) {
		return e
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(e.Parameters, &m) != nil {
		return e
	}
	if m == nil {
		m = map[string]json.RawMessage{}
	}
	v, _ := json.Marshal(cwd)
	key := "cwd"
	for {
		have, taken := m[key]
		if !taken {
			break
		}
		if bytes.Equal(bytes.TrimSpace(have), v) {
			return e
		}
		key = "_" + key
	}
	m[key] = v
	b, err := json.Marshal(m)
	if err != nil {
		return e
	}
	c := *e
	c.Parameters = b
	return &c
}

// hookAbsPath reports whether a path the harness or the tool input sends is
// absolute: it starts with "/", or it is absolute for the host, such as
// C:\work or \\server\share on Windows. A harness on Windows reports its
// working directory in the native form, and a check that read only "/" as
// absolute dropped that directory and checked a relative path in the other
// one alone.
func hookAbsPath(p string) bool {
	return strings.HasPrefix(p, "/") || filepath.IsAbs(p)
}

// hookToolGroup is a small heuristic so tool_groups-scoped policies match.
// Keep write and network capabilities distinct from read-only filesystem
// tools: grouping them together would make a write-classifier policy evaluate
// (and fail closed) on harmless reads.
func hookToolGroup(tool string) string {
	switch tool {
	case "write", "edit", "notebookedit", "apply_patch", "multiedit", "create":
		return "filesystem_writes"
	// Write-capable tool names of the Gemini CLI and Antigravity tool
	// contracts. Without these the
	// default bucket is "shell", so a tool-group-scoped policy such as
	// coding-agent-context-files never sees the write at all.
	case "write_file", "write_to_file", "replace", "replace_file_content", "multi_replace_file_content":
		return "filesystem_writes"
	case "http", "fetch", "webfetch", "web_fetch", "read_url_content":
		return "network_egress"
	default:
		// One table for the read surface: the same one the read classifiers use
		// to find the path a call touches. Before this, a Grep or Glob call fell
		// into the default "shell" bucket, so shell-scoped policies evaluated a
		// call that runs no shell and a tool_groups:[filesystem] policy never
		// saw the read surface at all.
		if engine.IsFileReadTool(tool) {
			return "filesystem"
		}
		return "shell"
	}
}

// selfProtectPaths expands -protect-self to the policy source location plus
// the coding-agent config dir ($HOME/.claude). Keeping this general: it
// protects the directory the policies live in (whether given via -policy-dir
// or the dir of -policy) so the agent can't rewrite the rules guarding it.
func selfProtectPaths(policyDir, policyFile string) []string {
	var out []string
	if policyDir != "" {
		out = append(out, filepath.Clean(policyDir))
	}
	if policyFile != "" {
		out = append(out, filepath.Dir(filepath.Clean(policyFile)))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		out = append(out, filepath.Join(home, ".claude"))
	}
	return out
}

// hookOutput is the PreToolUse response shape the harness reads.
type hookOutput struct {
	HookSpecificOutput struct {
		HookEventName            string `json:"hookEventName"`
		PermissionDecision       string `json:"permissionDecision,omitempty"`
		PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
	} `json:"hookSpecificOutput"`
}

// emitHookDecisionTo writes the hook JSON to w. It never returns an error
// to the caller — a hook must always exit 0.
// Hook dialects. The input shape and the output contract differ per harness,
// and emitting the wrong output contract is not a cosmetic bug: the Gemini
// CLI documentation states malformed hook stdout defaults to Allow, so a
// Claude-shaped answer handed to a harness that expects a top-level "decision"
// is a silent fail-open.
const (
	dialectClaude      = "claude"
	dialectAntigravity = "antigravity"
	dialectBoth        = "both"
)

// resolveHookDialect picks the output contract. An explicit -dialect wins;
// otherwise the input shape decides.
func resolveHookDialect(flagVal string, hasToolCall bool) string {
	switch flagVal {
	case dialectClaude, dialectAntigravity:
		return flagVal
	}
	if hasToolCall {
		return dialectAntigravity
	}
	return dialectClaude
}

// emitHookDecisionDialect writes the decision in the named dialect.
// Antigravity CLI 1.5.3 reads a top-level {"decision","reason"} object, with
// decision one of allow | deny | ask | force_ask, per the hooks.md shipped
// with that CLI. Claude Code and Codex read hookSpecificOutput.permissionDecision.
// resolveAntigravityEscalation maps our "ask" onto "force_ask", the stricter
// of the two approval values Antigravity CLI reads. Measurements. The 1.5.3 runs were local and
// their records are not in the repository. The 1.5.4 runs are in
// docs/evidence/harness-manifest-24eafd6.json.
//
//	1.5.3, headless, no --dangerously-skip-permissions, four runs:
//	  "force_ask" -> the write was refused in 4 of 4 runs; a write the hook
//	                 allowed landed in 3 of the 4
//	1.5.4, headless, with --dangerously-skip-permissions, three runs each:
//	  "ask"       -> the command ran in 3 of 3
//	  "force_ask" -> the command ran in 3 of 3
//
// No retained record shows "ask" without the flag. On 1.5.4 with the flag
// neither value stops a call; use -escalate-as deny there. -antigravity-escalation ask
// restores "ask" for an interactive operator who wants the "Always Allow"
// cache respected.
func resolveAntigravityEscalation(flagVal, decision string) string {
	if decision != "ask" {
		return decision
	}
	if flagVal == "ask" {
		return "ask"
	}
	return "force_ask"
}

// emitHookDecisionDialect writes every decision the hook gives. It is the one
// place a deny or ask reason gets its next step (withNextStep).
func emitHookDecisionDialect(w io.Writer, dialect, escalationDecision, decision, reason string) {
	if decision == "deny" || decision == "ask" {
		reason = withNextStep(reason)
	}
	if dialect == dialectAntigravity {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"decision": resolveAntigravityEscalation(escalationDecision, decision),
			"reason":   reason,
		})
		return
	}
	if dialect == dialectBoth {
		var out struct {
			hookOutput
			Decision string `json:"decision"`
			Reason   string `json:"reason"`
		}
		out.Decision = resolveAntigravityEscalation(escalationDecision, decision)
		out.Reason = reason
		out.HookSpecificOutput.HookEventName = "PreToolUse"
		out.HookSpecificOutput.PermissionDecision = decision
		out.HookSpecificOutput.PermissionDecisionReason = reason
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	emitHookDecisionTo(w, decision, reason)
}

func emitHookDecisionTo(w io.Writer, decision, reason string) {
	var out hookOutput
	out.HookSpecificOutput.HookEventName = "PreToolUse"
	out.HookSpecificOutput.PermissionDecision = decision
	out.HookSpecificOutput.PermissionDecisionReason = reason
	_ = json.NewEncoder(w).Encode(out)
}

// csvSet parses a comma list into a lowercased set.
func csvSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part != "" {
			out[part] = true
		}
	}
	return out
}

// splitCSVPaths parses a comma list of paths, trimming blanks. Paths are
// left as-is (ViolatesProtectedPaths cleans them).
func splitCSVPaths(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// repeatablePathFlag preserves paths exactly, including commas. The legacy
// -protect-paths comma list remains supported for hand-written invocations,
// while generated integrations use repeatable -protect-path flags so valid
// filesystem names cannot be split accidentally.
type repeatablePathFlag []string

func (p *repeatablePathFlag) String() string {
	return strings.Join(*p, ",")
}

func (p *repeatablePathFlag) Set(value string) error {
	if strings.TrimSpace(value) == "" {
		return errors.New("protected path cannot be empty")
	}
	*p = append(*p, value)
	return nil
}

const hookUsage = `tg hook — PreToolUse guard for coding agents

Usage:
  tg hook (-policy-dir DIR | -policy FILE) [-mode shadow|enforcement]
          [-agent-id NAME] [-dialect auto|claude|antigravity]
          [-escalate-as ask|deny] [-antigravity-escalation force_ask|ask]
          [-fail-closed] [-fail-closed-tools bash,write,edit]
          [-fail-closed-groups shell,filesystem_writes,network_egress]
          [-protect-path PATH ...] [-protect-paths P1,P2]
          [-protect-self] [-protect-path PATH ...] [-protect-paths P1,P2]
          [-protect-escalate]
          [-protect-read-path PATH ...] [-protect-read-paths P1,P2]
          [-unknown-tools-deny]
          [-audit-log FILE [-audit-required] [-audit-rotate-bytes N]]
          [-dispatch gh_read]
          [-escalation-reviewer PROGRAM] [-escalation-reviewer-max-score 0.10]
          [-escalation-reviewer-timeout 8s] [-publish-scan=false]

Reads ONE PreToolUse JSON object on stdin, evaluates it, and writes one
decision to stdout. Always exits 0.

  -dialect claude       hookSpecificOutput.permissionDecision: deny|ask|allow
                        (Claude Code, Codex CLI)
  -dialect antigravity  top-level {"decision","reason"}: deny|force_ask|ask|allow
                        (Antigravity CLI)
  -dialect auto         default: antigravity when stdin carries a toolCall
                        object, claude otherwise

  -escalate-as deny     return a policy escalation as deny. Use it for a
                        harness that runs a call answered ask (see
                        docs/support-matrix.md) and for unattended runs.
  -antigravity-escalation ask
                        emit ask instead of force_ask in the antigravity
                        dialect. Antigravity CLI 1.5.4 ran the call
                        after either value when started with
                        --dangerously-skip-permissions (see
                        docs/support-matrix.md for the versions measured).
  -escalation-reviewer PROGRAM
                        enforcement mode, without -dispatch: run PROGRAM
                        for each escalated call. A harm score at or below
                        -escalation-reviewer-max-score turns the escalation
                        into an allow; any reviewer error keeps it. The
                        review is stored in the call's audit record
                        (deep_eval_result), inside the chain hash.
  -publish-scan=false   do not scan what a shell call publishes. By default,
                        before git add, git commit, git push, gh gist,
                        gh release or gh api --input, the hook reads the
                        content the command would publish (within 500ms
                        and 1 MiB) and sets parameters.publish_scan to
                        {status, findings: [{file, rule}], note}; the
                        keys themselves are never copied. A publish_scan
                        parameter the agent sends is always removed.
  -audit-required       with -audit-log, write the record before the
                        decision and deny an allowed or asked call whose
                        record cannot be written (full disk, permissions,
                        lock wait over 2s, broken or pruned chain).
                        Without it a failed write is reported on stderr
                        and the decision stands. No effect in -mode shadow.
  -audit-rotate-bytes N with -audit-log, move the log to FILE.1, FILE.2, ...
                        before a record would make it reach N bytes, so a
                        call checks only the current segment and its link
                        to the previous one; tg verify checks the whole
                        set. 0 (the default) checks the whole log per call.

On an internal error (unparseable stdin, a policy load failure, an evaluator
panic) the hook fails CLOSED — deny — for a tool in the shell,
filesystem_writes or network_egress group and for a payload it cannot
attribute to a tool. A read-only tool is allowed, so a broken policy file can
still be opened and repaired. -fail-closed denies every tool on error;
-fail-closed-tools and -fail-closed-groups replace the default set;
-fail-open allows on every error, which was the default before 0.9.0.

-dispatch gh_read (enforcement mode only) changes what an allowed call to a
shell tool returns (a known shell tool name such as Bash, run_command or
powershell, or a tool in the shell tool group that has a command parameter;
other tools keep the policy decision): a verified gh read
allows; a validated literal pwd or ls returns no decision in the claude
dialect so the client's permission rules apply.
Other dialects ask for pwd or ls, and every other command asks in all
dialects. Load it without a broad rule that escalates gh commands, because
escalate outranks allow. Every internal error then denies for every tool,
and the hook runs its evaluation in a supervised child process: a crash,
timeout, non-zero exit or malformed child output denies.
`

// maxHookParamVariants bounds how many alias candidates one call can raise.
// Bounded so a hostile payload cannot make the hook evaluate an unbounded
// number of envelopes; beyond the limit the decision escalates rather than
// claiming the sampled subset was complete.
const maxHookParamVariants = 16

// hookAliasCandidate is one distinct value of an alias family that differs
// from the value on the canonical key: the hook also checks the call with
// that value on the canonical key.
type hookAliasCandidate struct {
	canonical string
	value     json.RawMessage
}

// hookAliasFamily is a canonical parameter key and the normalized key names
// that alias it.
type hookAliasFamily struct {
	canonical string
	aliases   map[string]bool
}

// hookAliasFamilies are the alias families in the order the hook checks
// them. file_path is first.
var hookAliasFamilies = []hookAliasFamily{
	{"file_path", pathAliasNames},
	{"content", contentAliasNames},
	{"command", commandAliasNames},
}

// hookAliasCandidates returns the alias candidates of a parameters object,
// in a fixed order. More than maxHookParamVariants of them means the hook
// cannot check every spelling.
func hookAliasCandidates(m map[string]json.RawMessage) []hookAliasCandidate {
	return hookAliasCandidatesIn(m, hookAliasFamilies)
}

// hookAliasCandidatesIn returns the candidates of the given families only.
func hookAliasCandidatesIn(m map[string]json.RawMessage, families []hookAliasFamily) []hookAliasCandidate {
	if len(m) == 0 {
		return nil
	}
	norm := func(k string) string {
		var b strings.Builder
		for _, r := range k {
			switch r {
			case '_', '-', ' ', '.':
			default:
				b.WriteRune(unicode.ToLower(r))
			}
		}
		return b.String()
	}
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []hookAliasCandidate
	for _, fam := range families {
		base := hookAliasValueKey(m[fam.canonical])
		seenValues := map[string]bool{}
		for _, k := range keys {
			if !fam.aliases[norm(k)] {
				continue
			}
			v := m[k]
			value := hookAliasValueKey(v)
			if value == base {
				continue
			}
			if seenValues[value] {
				continue
			}
			seenValues[value] = true
			out = append(out, hookAliasCandidate{fam.canonical, v})
		}
	}
	return out
}

// eachHookParamVariant encodes one parameters object per candidate, with the
// candidate value on the canonical key, and passes each to yield before it
// encodes the next. It stops after maxHookParamVariants distinct objects, or
// when yield returns false; it then returns false.
func eachHookParamVariant(m map[string]json.RawMessage, cands []hookAliasCandidate, yield func(json.RawMessage) bool) bool {
	seen := map[[sha256.Size]byte]bool{}
	n := 0
	for _, c := range cands {
		if n >= maxHookParamVariants {
			break
		}
		mm := make(map[string]json.RawMessage, len(m)+1)
		for k, v := range m {
			mm[k] = v
		}
		mm[c.canonical] = c.value
		b, err := json.Marshal(mm)
		if err != nil {
			continue
		}
		h := sha256.Sum256(b)
		if seen[h] {
			continue
		}
		seen[h] = true
		n++
		if !yield(b) {
			return false
		}
	}
	return true
}

// hookParamVariants returns one parameters object per distinct value in each
// alias family, with that value placed on the canonical key the policies read.
// The base object is NOT included (the caller already evaluates it). The second
// return is true when candidates exceeded the limit and were truncated.
func hookParamVariants(raw json.RawMessage) ([]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &m) != nil || len(m) == 0 {
		return nil, false
	}
	cands := hookAliasCandidates(m)
	var out []json.RawMessage
	eachHookParamVariant(m, cands, func(b json.RawMessage) bool {
		out = append(out, b)
		return true
	})
	return out, len(cands) > maxHookParamVariants
}

// hookAliasValueKey compares decoded strings, so JSON escape spellings do not
// consume the variant limit. Other types retain their JSON identity; malformed
// typed values are still rejected by hookInputMalformed when failing closed.
func hookAliasValueKey(raw json.RawMessage) string {
	var s string
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '"' && json.Unmarshal(trimmed, &s) == nil {
		return "string:" + s
	}
	return "json:" + string(trimmed)
}

// hookEnvelopeSet is the list of envelopes `tg hook` checks for one call:
// the call and one copy per alias candidate, and for an apply_patch call that
// names files, one envelope per file with its own alias candidates. Tool
// name, group, agent and session stay identical: only the parameters differ.
// all builds each envelope when it is read, so a large call is not held in
// many envelopes at the same time, and a reader can stop at the first deny.
type hookEnvelopeSet struct {
	base       *domain.ActionEnvelope
	baseParams map[string]json.RawMessage
	baseCands  []hookAliasCandidate
	// withBase is false when the files of a patch replace the call.
	withBase bool
	patch    *applyPatchPlan
	// truncated is true when an envelope has more alias candidates than
	// maxHookParamVariants.
	truncated bool
}

// newHookEnvelopeSet returns the envelopes of the call env with the
// parameters raw. deny is set when an apply_patch call is denied before any
// check (an empty path, too many files or work directories).
func newHookEnvelopeSet(env *domain.ActionEnvelope, raw json.RawMessage, cwd string) (*hookEnvelopeSet, string) {
	s := &hookEnvelopeSet{base: env, withBase: true}
	if len(raw) == 0 || json.Unmarshal(raw, &s.baseParams) != nil {
		s.baseParams = nil
	}
	s.baseCands = hookAliasCandidates(s.baseParams)
	s.truncated = len(s.baseCands) > maxHookParamVariants
	plan, deny, isPatch := applyPatchPlanFor(env, cwd)
	if isPatch && deny == "" {
		// When the keys 22ed838 read (command, input, patch) name no file,
		// that version checked the call unchanged. That check stays, next
		// to the envelope of each file, and the strictest decision wins.
		// Also keep the base envelope whenever the caller supplied explicit
		// file_path or content keys so applyPatchPlanFor cannot drop
		// caller-supplied file_path or overwrite caller-supplied content.
		_, hasCallerFilePath := s.baseParams["file_path"]
		_, hasCallerContent := s.baseParams["content"]
		if applyPatchMainKeysNameFiles(env) && !hasCallerFilePath && !hasCallerContent {
			s.withBase = false
			s.truncated = false
		}
		s.patch = plan
		for i := range plan.files {
			s.truncated = s.truncated || len(plan.cands(i, true)) > maxHookParamVariants
		}
	}
	return s, deny
}

// all yields the envelopes in a fixed order: the call and its alias
// copies, then each file of a patch followed by its alias copies.
func (s *hookEnvelopeSet) all() iter.Seq[*domain.ActionEnvelope] {
	return func(yield func(*domain.ActionEnvelope) bool) {
		if s.withBase && !yieldWithVariants(s.base, s.baseParams, s.baseCands, yield) {
			return
		}
		if s.patch == nil {
			return
		}
		for i := range s.patch.files {
			if !s.patch.yieldFile(i, true, yield) {
				return
			}
		}
	}
}

// protectViews yields the envelopes for the protected-path check, in the
// order of all. For the files of a patch it yields the envelopes of
// protectEnvelope, with the alias copies of the file_path family only: a
// copy of the content or command family differs only in a key the check does
// not read for apply_patch, so its verdict is the verdict of the file.
func (s *hookEnvelopeSet) protectViews() iter.Seq[*domain.ActionEnvelope] {
	return func(yield func(*domain.ActionEnvelope) bool) {
		if s.withBase && !yieldWithVariants(s.base, s.baseParams, s.baseCands, yield) {
			return
		}
		if s.patch == nil {
			return
		}
		light := !shelltool.Is(s.base.ToolName) && s.base.ToolGroup != "shell"
		for i := range s.patch.files {
			if !s.patch.yieldFile(i, !light, yield) {
				return
			}
		}
	}
}

// yieldFile yields the envelope of file i of a patch and its alias copies,
// as yieldWithVariants does. With full false it yields protectEnvelope and
// the copies of the file_path family only: a copy of the content or command
// family differs only in a key the check does not read for apply_patch.
func (p *applyPatchPlan) yieldFile(i int, full bool, yield func(*domain.ActionEnvelope) bool) bool {
	e := p.protectEnvelope(i)
	if full {
		e = p.envelope(i)
	}
	if !yield(e) {
		return false
	}
	k := 0
	return p.eachVariant(i, full, func(b json.RawMessage) bool {
		k++
		v := *e
		v.Parameters = b
		v.EnvelopeID = fmt.Sprintf("%s-alias-%d", e.EnvelopeID, k)
		return yield(&v)
	})
}

// yieldWithVariants yields e and then one copy of e per alias candidate,
// with the parameters of that candidate.
func yieldWithVariants(e *domain.ActionEnvelope, params map[string]json.RawMessage, cands []hookAliasCandidate, yield func(*domain.ActionEnvelope) bool) bool {
	if !yield(e) {
		return false
	}
	i := 0
	return eachHookParamVariant(params, cands, func(b json.RawMessage) bool {
		i++
		v := *e
		v.Parameters = b
		v.EnvelopeID = fmt.Sprintf("%s-alias-%d", e.EnvelopeID, i)
		return yield(&v)
	})
}

// rankHookAction orders engine outcomes by how protective they are, so the
// strictest of several alias evaluations wins. Shadow-mode actions rank as the
// least protective because they do not stop anything.
func rankHookAction(a domain.ActionTaken) int {
	switch a {
	case domain.ActionDenied:
		return 3
	case domain.ActionEscalated:
		return 2
	default:
		return 0
	}
}

// evaluateHookEnvelopes evaluates every alias variant and returns the strictest
// result. One candidate denied is enough: the guard cannot know which spelling
// the harness will act on. The first deny is the result, so the evaluation
// stops there. env is evaluated when envs yields nothing.
func evaluateHookEnvelopes(env *domain.ActionEnvelope, envs iter.Seq[*domain.ActionEnvelope], policies []domain.Policy, mode domain.PolicyMode) *domain.EvaluationResult {
	ev := engine.NewEvaluator()
	var best *domain.EvaluationResult
	// Every judge call made for this hook call is recorded, from every
	// candidate evaluated, not only from the one whose result wins: a safe
	// verdict on one spelling is still a judge call that happened. The
	// duration is the time of all evaluations together.
	var judged []domain.JudgeRecord
	var durationMs float64
	for e := range envs {
		r := ev.Evaluate(e, policies, mode)
		judged = append(judged, r.JudgeEvaluations...)
		durationMs += r.EvaluationDurationMs
		if best == nil || rankHookAction(r.ActionTaken) > rankHookAction(best.ActionTaken) {
			best = r
		}
		if best.ActionTaken == domain.ActionDenied {
			break
		}
	}
	if best == nil {
		best = ev.Evaluate(env, policies, mode)
		judged = append(judged, best.JudgeEvaluations...)
		durationMs += best.EvaluationDurationMs
	}
	best.JudgeEvaluations = judged
	best.EvaluationDurationMs = durationMs
	return best
}
