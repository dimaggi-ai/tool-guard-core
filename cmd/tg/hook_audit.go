package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/audit"
	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
	"github.com/dimaggi-ai/tool-guard-core/pkg/engine"
	"github.com/dimaggi-ai/tool-guard-core/pkg/policyload"
)

// appendHookAudit writes the hook's decision to a SHA-256 hash-chained JSONL
// log so the tg hook path leaves a tamper-evident record — the same audit
// property tg-proxy provides. Best-effort: an append failure does NOT change
// the decision (that was already made); the record is what's at risk, not the
// enforcement. Returns an error only for the caller to optionally log.
//
// Before resuming, the existing chain is verified under the append lock, so
// the hook does not extend a chain its own offline verifier considers
// invalid. Without rotation that is the whole log, O(n) in its size; with
// -audit-rotate-bytes it is the active segment and its link to the last
// record of the previous one (see verifyHookAuditChain).
func appendHookAudit(path string, env *domain.ActionEnvelope, result *domain.EvaluationResult, decision, reason string, policySetHashes ...string) error {
	return appendHookAuditReviewed(path, env, result, nil, decision, reason, policySetHashes...)
}

// hookAuditLog is the hook's audit log: its path, and the size at which the
// hook moves the active file to the next numbered segment (0: never).
type hookAuditLog struct {
	path        string
	rotateBytes int64
	// lockBy, when set, is the latest time the append waits for the audit
	// lock. A record written after the decision must not keep the hook
	// running past the harness's time limit: a hook the harness stops is
	// an error the harness ignores, and the call runs.
	lockBy time.Time
}

// hookLateAuditWait is how long past hookCallBudget a record written after
// the decision may wait for the audit lock. hookCallBudget plus this stays
// under the 10-second timeout tg protect installs.
const hookLateAuditWait = 300 * time.Millisecond

// writtenAfterDecision is l for a record written after the decision of a
// call whose budget ends at deadline.
func (l hookAuditLog) writtenAfterDecision(deadline time.Time) hookAuditLog {
	if !deadline.IsZero() {
		l.lockBy = deadline.Add(hookLateAuditWait)
	}
	return l
}

// appendHookAuditReviewed is appendHookAudit with the outcome of an
// -escalation-reviewer call. The review is stored in deep_eval_result, which
// the canonical trace hashes, so a review cannot be edited or dropped from a
// record without breaking the chain.
func appendHookAuditReviewed(path string, env *domain.ActionEnvelope, result *domain.EvaluationResult, review *domain.DeepEvalRecord, decision, reason string, policySetHashes ...string) error {
	return hookAuditLog{path: path}.append(env, result, review, decision, reason, policySetHashes...)
}

func (l hookAuditLog) append(env *domain.ActionEnvelope, result *domain.EvaluationResult, review *domain.DeepEvalRecord, decision, reason string, policySetHashes ...string) error {
	path := l.path
	amount, amountStatus := engine.EvaluatedAmount(env)
	timestamp := env.Timestamp
	if timestamp.IsZero() {
		timestamp = time.Now().UTC()
	}
	policySetHash, err := policyload.PolicySetHash(nil)
	if err != nil {
		return err
	}
	if len(policySetHashes) > 0 && policySetHashes[0] != "" {
		policySetHash = policySetHashes[0]
	}
	trace := domain.DecisionTrace{
		CanonicalVersion:   audit.CanonicalTraceVersion,
		TraceID:            fmt.Sprintf("trc-%d", time.Now().UnixNano()),
		Timestamp:          timestamp.UTC(),
		OrgID:              env.OrgID,
		EnvelopeID:         env.EnvelopeID,
		AgentID:            env.AgentID,
		AgentVersion:       env.AgentVersion,
		SessionID:          env.SessionID,
		TurnNumber:         env.TurnNumber,
		ToolName:           env.ToolName,
		ToolGroup:          env.ToolGroup,
		Amount:             amount,
		AmountParseStatus:  amountStatus,
		ParametersRedacted: append([]byte(nil), env.ParametersRedacted...),
	}
	if result == nil {
		// Pre-evaluation operational decisions have no engine provenance. Keep a
		// synthetic outcome for those paths only (protected paths, load errors,
		// unknown-tool rejection, and configured fail-open/fail-closed handling).
		trace.Decision, trace.ActionTaken = hookDecisionToDomain(decision)
		trace.DecisionReason = reason
	} else {
		// Preserve the engine's complete result. Reducing this to the hook's
		// allow|ask|deny response discards shadow-mode telemetry: a raw deny with
		// action_taken=allowed_shadow must remain visible in the audit record.
		trace.Decision = result.Decision
		trace.ActionTaken = result.ActionTaken
		trace.DecisionReason = result.DecisionReason
		trace.Mode = result.EffectiveMode
		trace.PoliciesMatched = result.PoliciesMatched
		trace.RulesEvaluated = result.RulesEvaluated
		trace.RulesTriggered = result.RulesTriggered
		trace.RuleResults = result.RuleResults
		trace.AppliedRuleResults = result.AppliedRuleResults
		trace.PrimaryCitation = result.PrimaryCitation
		trace.AppliedPrimaryCitation = result.AppliedPrimaryCitation
		trace.SuggestedResponse = result.SuggestedResponse
		trace.IsNearMiss = result.IsNearMiss
		// Zero only when no engine evaluation ran; an evaluation that
		// called a judge always reports a nonzero duration.
		trace.EvaluationDurationMs = result.EvaluationDurationMs
		// Safe verdicts included: they are the denominator of the judge's
		// error rate.
		trace.JudgeEvaluations = append([]domain.JudgeRecord(nil), result.JudgeEvaluations...)
	}
	if review != nil {
		r := *review
		trace.DeepEvalResult = &r
	}
	if err := audit.StampProvenance(&trace, resolvedEngineVersion(), policySetHash); err != nil {
		return err
	}

	// Serialize concurrent hook processes: two appends that both read the same
	// tail hash would fork the chain. A bounded OS advisory lock, released by
	// the kernel if its holder exits, covers verify → hash → append → sync.
	unlock, err := acquireAuditLockBy(path, l.lockBy)
	if err != nil {
		return err
	}
	defer unlock()

	tail, err := verifyHookAuditChain(path, l.rotateBytes)
	if err != nil {
		return err
	}
	needsSeparator := tail.needsSeparator
	trace.PreviousTraceHash = tail.prev
	h, err := audit.ComputeCanonicalTraceHash(&trace)
	if err != nil {
		return err
	}
	trace.TraceHash = h

	line, err := audit.MarshalTraceRecord(&trace)
	if err != nil {
		return err
	}
	// Rotate before the write, as tg-proxy does: a record that would make a
	// non-empty active file meet or exceed the limit starts the next segment.
	recordBytes := int64(len(line)) + 1
	if needsSeparator {
		recordBytes++
	}
	if l.rotateBytes > 0 && tail.activeSize > 0 && tail.activeSize+recordBytes >= l.rotateBytes {
		if err := rotateHookAuditLog(path, tail.siblings, needsSeparator); err != nil {
			return err
		}
		needsSeparator = false
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND|auditOpenNoBlock, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := auditRegularFile(f, path); err != nil {
		return err
	}
	record := make([]byte, 0, len(line)+2)
	if needsSeparator {
		record = append(record, '\n')
	}
	record = append(record, line...)
	record = append(record, '\n')
	n, err := f.Write(record)
	if err == nil && n != len(record) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return err
	}
	return f.Sync()
}

// appendHookAuditBestEffort preserves the hook decision when audit persistence
// fails, but reports the lost record so operators do not mistake a silent gap
// for a complete audit trail.
func appendHookAuditBestEffort(stderr io.Writer, path string, env *domain.ActionEnvelope, result *domain.EvaluationResult, decision, reason string, policySetHashes ...string) {
	hookAuditLog{path: path}.appendBestEffort(stderr, env, result, nil, decision, reason, policySetHashes...)
}

func (l hookAuditLog) appendBestEffort(stderr io.Writer, env *domain.ActionEnvelope, result *domain.EvaluationResult, review *domain.DeepEvalRecord, decision, reason string, policySetHashes ...string) {
	if err := l.append(env, result, review, decision, reason, policySetHashes...); err != nil {
		fmt.Fprintf(stderr, "tg hook: audit append failed — decision unchanged, record not written: %v\n", err)
	}
}

// acquireAuditLock takes an OS advisory lock on <path>.lock so concurrent hook
// processes serialize their verify-then-append transaction and cannot fork the
// chain. The kernel releases the lock when a holder exits, so crash recovery
// never relies on an unsafe age-based lockfile steal. The lockfile itself is
// intentionally persistent: removing it would let another process lock a new
// inode while the old inode is still locked.
//
// Acquisition remains bounded so audit contention cannot indefinitely delay a
// hook decision. Returns an error (not a no-op unlock) on give-up so the caller
// skips this record rather than appending unlocked.
//
// Without rotation each holder verifies the whole chain, so the wait must
// cover a queue of parallel calls: with 200ms, 16 parallel calls on a
// 1000-record log lost 30 of 48 records. auditLockWait is a variable only for
// tests.
var auditLockWait = 2 * time.Second

func acquireAuditLock(path string) (func(), error) {
	return acquireAuditLockBy(path, time.Time{})
}

// acquireAuditLockBy is acquireAuditLock that gives up at by as well, when
// by is set and comes before the end of auditLockWait.
func acquireAuditLockBy(path string, by time.Time) (func(), error) {
	wait := auditLockWait
	if !by.IsZero() {
		wait = max(min(wait, time.Until(by)), 0)
	}
	const retry = 2 * time.Millisecond
	lockPath := path + ".lock"
	if lfi, lerr := os.Lstat(lockPath); lerr == nil {
		if lfi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("audit: lock %s is a symbolic link", lockPath)
		}
		if !lfi.Mode().IsRegular() {
			return nil, fmt.Errorf("audit: lock %s is not a regular file (%s)", lockPath, lfi.Mode().Type())
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return nil, fmt.Errorf("audit: lstat lock %s: %w", lockPath, lerr)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|auditOpenNoBlock, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open lock %s: %w", lockPath, err)
	}
	if err := auditRegularFile(f, lockPath); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("audit: %w", err)
	}

	deadline := time.Now().Add(wait)
	for {
		locked, lockErr := tryAuditFileLock(f)
		if lockErr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("audit: lock %s: %w", lockPath, lockErr)
		}
		if locked {
			return func() {
				_ = unlockAuditFile(f)
				_ = f.Close()
			}, nil
		}
		if !time.Now().Before(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("audit: could not acquire lock %s within %s", lockPath, wait)
		}
		time.Sleep(retry)
	}
}

// auditRegularFile returns an error when the open audit log is not a regular
// file. A named pipe or a device at the log path would hold the hook (a pipe
// read waits for a writer; a device can be read without end), and the
// harness can treat a hook that does not end as a hook that allowed the
// call.
func auditRegularFile(f *os.File, path string) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("the audit log %s is not a regular file (%s)", path, fi.Mode().Type())
	}
	return nil
}

func hookDecisionToDomain(decision string) (domain.Decision, domain.ActionTaken) {
	switch decision {
	case "deny":
		return domain.DecisionDenied, domain.ActionDenied
	case "ask":
		return domain.DecisionEscalated, domain.ActionEscalated
	default:
		return domain.DecisionAllowed, domain.ActionAllowed
	}
}

// rotateHookAuditLog moves the active file to the next numbered segment
// (<log>.N, after the siblings the caller verified) and creates an empty
// active file. The caller holds the append lock. The old file gets its final
// LF first, so each segment ends at a record boundary, and is synced before
// the rename. When the rename fails nothing has moved: the record is then
// appended to the active file and the next call tries again.
func rotateHookAuditLog(path string, siblings []string, needsSeparator bool) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|auditOpenNoBlock, 0)
	if err != nil {
		return err
	}
	if err := auditRegularFile(f, path); err != nil {
		_ = f.Close()
		return err
	}
	if needsSeparator {
		if _, err := f.Write([]byte{'\n'}); err != nil {
			_ = f.Close()
			return err
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	to := fmt.Sprintf("%s.%d", path, len(siblings)+1)
	if _, err := os.Lstat(to); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("audit rotation: %s already exists", to)
	}
	if err := audit.RenameSegment(path, to); err != nil {
		fmt.Fprintf(os.Stderr, "tg hook: the audit log was not rotated, so this record is appended to %s: %v\n", path, err)
		return nil
	}
	nf, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|auditOpenNoBlock, 0o600)
	if err != nil {
		return fmt.Errorf("audit rotation: create %s after moving the log to %s: %w", path, to, err)
	}
	if err := nf.Sync(); err != nil {
		_ = nf.Close()
		return err
	}
	if err := nf.Close(); err != nil {
		return err
	}
	return audit.SyncDirectory(filepath.Dir(path))
}

// hookAuditTail is what an append needs from the verified chain.
type hookAuditTail struct {
	prev           string   // trace hash of the last record; "" at genesis
	needsSeparator bool     // the last record has no final LF
	activeSize     int64    // bytes in the active file
	siblings       []string // the numbered segments, oldest first
}

// verifyHookAuditChain verifies the existing log before an append and returns
// its tail. A missing log is a new chain. The caller holds the append lock.
//
// With no numbered segments the whole active file is replayed. With segments
// and rotation on, the active file is replayed from the last record of the
// newest segment, which audit.SegmentTail checks on its own, so the cost of a
// call is bounded by the segment size; the older records are checked by
// tg verify, which replays the whole set from genesis. With rotation off, or
// when the active file is missing or empty (a rotation that stopped after the
// rename), the whole set is replayed.
func verifyHookAuditChain(path string, rotateBytes int64) (hookAuditTail, error) {
	var tail hookAuditTail
	siblings, err := audit.RotatedSiblings(path)
	if err != nil {
		return tail, err
	}
	tail.siblings = siblings
	f, err := os.OpenFile(path, os.O_RDONLY|auditOpenNoBlock, 0)
	if err != nil && !os.IsNotExist(err) {
		return tail, err
	}
	if err == nil {
		defer f.Close()
		if err := auditRegularFile(f, path); err != nil {
			return tail, err
		}
		st, err := f.Stat()
		if err != nil {
			return tail, err
		}
		tail.activeSize = st.Size()
	} else {
		f = nil
	}

	var report *audit.StreamReport
	switch {
	case len(siblings) == 0:
		if f == nil {
			return tail, nil
		}
		report, err = audit.VerifyChainFromReader(f)
	case rotateBytes > 0 && tail.activeSize > 0:
		var hash, version string
		hash, version, err = hookSegmentTail(siblings[len(siblings)-1])
		if err != nil {
			return tail, fmt.Errorf("verify existing audit chain: %w", err)
		}
		report, err = audit.VerifyChainSegment(f, hash, version)
	default:
		report, err = verifyHookAuditSet(siblings, f)
	}
	if err != nil {
		return tail, fmt.Errorf("verify existing audit chain: %w", err)
	}
	if report.Pruned {
		return tail, fmt.Errorf("cannot append to a pruned audit chain")
	}
	if !report.Intact {
		where := path
		if len(siblings) > 0 && !(rotateBytes > 0 && tail.activeSize > 0) {
			where = path + " and its numbered segments (line numbers count across the set, oldest first)"
		}
		return tail, fmt.Errorf("existing audit chain in %s failed at line %d: %s", where, report.FirstFailureAt, report.FailureReason)
	}
	tail.prev = report.Tail
	// The next record follows the last one in the set: in the active file,
	// or, when that is empty, in the newest segment.
	last := f
	if tail.activeSize == 0 {
		last = nil
		if len(siblings) > 0 {
			sf, err := os.OpenFile(siblings[len(siblings)-1], os.O_RDONLY|auditOpenNoBlock, 0)
			if err != nil {
				return tail, err
			}
			defer sf.Close()
			last = sf
		}
	}
	if last != nil {
		tail.needsSeparator, err = audit.NeedsRecordSeparator(last)
		if err != nil {
			return tail, fmt.Errorf("inspect existing audit delimiter: %w", err)
		}
	}
	return tail, nil
}

// hookSegmentTail is audit.SegmentTail of the segment at path.
func hookSegmentTail(path string) (string, string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|auditOpenNoBlock, 0)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	if err := auditRegularFile(f, path); err != nil {
		return "", "", err
	}
	hash, version, err := audit.SegmentTail(f)
	if err != nil {
		return "", "", fmt.Errorf("%s: %w", path, err)
	}
	return hash, version, nil
}

// verifyHookAuditSet replays the numbered segments and then the active file
// (nil when absent) as one chain from genesis. It opens one segment at a
// time, so a long set does not hold a descriptor per file.
func verifyHookAuditSet(siblings []string, active *os.File) (*audit.StreamReport, error) {
	readers := make([]io.Reader, 0, len(siblings)+1)
	segs := make([]*segmentReader, 0, len(siblings))
	for _, p := range siblings {
		s := &segmentReader{path: p}
		segs = append(segs, s)
		readers = append(readers, s)
	}
	if active != nil {
		readers = append(readers, active)
	}
	defer func() {
		for _, s := range segs {
			s.close()
		}
	}()
	return audit.VerifyChainFromReader(io.MultiReader(readers...))
}

// segmentReader reads one segment, opening it at the first read and closing
// it at its end.
type segmentReader struct {
	path string
	f    *os.File
	done bool
}

func (s *segmentReader) Read(p []byte) (int, error) {
	if s.done {
		return 0, io.EOF
	}
	if s.f == nil {
		f, err := os.OpenFile(s.path, os.O_RDONLY|auditOpenNoBlock, 0)
		if err != nil {
			return 0, err
		}
		if err := auditRegularFile(f, s.path); err != nil {
			_ = f.Close()
			return 0, err
		}
		s.f = f
	}
	n, err := s.f.Read(p)
	if err == io.EOF {
		s.close()
		s.done = true
	}
	return n, err
}

func (s *segmentReader) close() {
	if s.f != nil {
		_ = s.f.Close()
		s.f = nil
	}
}
