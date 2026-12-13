package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// MaxTraceRecordBytes is the largest JSONL decision-trace record accepted by
// the streaming verifier. Writers that recover a chain tail should use the
// same bound so they never append after a record the verifier cannot replay.
const MaxTraceRecordBytes = 4 * 1024 * 1024

// MaxTraceRecordScanBytes includes delimiter headroom for scanners. Two bytes
// cover both the LF emitted by Tool Guard and CRLF input produced by Windows
// tooling; callers still enforce MaxTraceRecordBytes on the logical record.
const MaxTraceRecordScanBytes = MaxTraceRecordBytes + 2

// NeedsRecordSeparator reports whether a JSONL writer must prefix its next
// record with LF. VerifyChainFromReader accepts a final record terminated by
// EOF, so a writer that resumes such a valid chain must add the missing
// delimiter before appending another object. ReadAt preserves the file offset.
func NeedsRecordSeparator(f *os.File) (bool, error) {
	st, err := f.Stat()
	if err != nil {
		return false, err
	}
	if st.Size() == 0 {
		return false, nil
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], st.Size()-1); err != nil {
		return false, err
	}
	return last[0] != '\n', nil
}

// MarshalTraceRecord serializes one JSONL record and enforces the same logical
// record ceiling as VerifyChainFromReader. All audit writers use this helper so
// none can create a chain that the verifier cannot replay.
//
// A canonical v3 trace is stored with UTC timestamps and with the rounded
// value of each float that v3 hashes after rounding (see v3WriterForm). The
// trace hash does not change; the verifier requires a v3 line to be exactly
// this encoding.
func MarshalTraceRecord(trace *domain.DecisionTrace) ([]byte, error) {
	if trace != nil && trace.CanonicalVersion == canonicalTraceVersionV3 {
		trace = v3WriterForm(trace)
	}
	raw, err := json.Marshal(trace)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxTraceRecordBytes {
		return nil, fmt.Errorf("audit record is %d bytes; maximum is %d", len(raw), MaxTraceRecordBytes)
	}
	return raw, nil
}

// StreamReport is the result of a streaming chain verification.
//
// Intact is true only if every line parses, hashes match the canonical
// recomputation, and every PreviousTraceHash links to the prior record's
// TraceHash. Tail is the last verified TraceHash — handed to the caller
// so they can pin "the chain as I saw it ended here" elsewhere (e.g. an
// evidence pack manifest).
type StreamReport struct {
	Pruned         bool   `json:"pruned,omitempty"`
	Intact         bool   `json:"intact"`
	Records        int    `json:"records"`
	FirstTraceID   string `json:"first_trace_id,omitempty"`
	Tail           string `json:"tail_hash,omitempty"`
	FirstFailureAt int    `json:"first_failure_at,omitempty"` // 1-indexed line number
	FailureReason  string `json:"failure_reason,omitempty"`
	Note           string `json:"note,omitempty"` // free-form info, e.g. rotation files walked
}

// Note texts for v1/v2 fields that Intact does not cover. They are in Note,
// not in new StreamReport fields, so that StreamReport stays comparable.
const (
	noteUnhashedFields = "Fields outside the trace hash of v1/v2 records (intact does not cover their values): "
	noteUnknownFields  = "Fields DecisionTrace does not define, in v1/v2 records (intact does not cover them): "
)

func countFields(dst map[string]int, names []string) {
	for _, n := range names {
		dst[n]++
	}
}

// fieldCountsNote renders counts as "name (N records), ..." sorted by name.
func fieldCountsNote(prefix string, counts map[string]int) string {
	names := make([]string, 0, len(counts))
	for n := range counts {
		names = append(names, n)
	}
	sort.Strings(names)
	parts := make([]string, len(names))
	for i, n := range names {
		unit := "records"
		if counts[n] == 1 {
			unit = "record"
		}
		parts[i] = fmt.Sprintf("%s (%d %s)", n, counts[n], unit)
	}
	return prefix + strings.Join(parts, ", ") + "."
}

// VerifyChainFromReader replays a JSONL stream of decision traces and
// reports whether the chain is tamper-free. One round-trip, with no DB,
// no network and no Tool Guard infrastructure. This is the primitive an
// auditor's offline `tg verify -file decisions.jsonl` runs on.
//
// Verification rules:
//   - Each nonempty line must be a decision trace.
//   - The first record must be a genesis trace. A leading prune checkpoint
//     fails with Pruned set; use VerifyPrunedChainFromReader to accept one.
//   - For record N>1, trace.PreviousTraceHash must equal record N-1's TraceHash.
//   - trace.TraceHash must equal ComputeCanonicalTraceHash(...) with this
//     record version's canonical field projection.
//
// On the first violation the report's Intact is false, FirstFailureAt
// pins the line, and FailureReason explains why. The function still
// returns nil; callers check report.Intact.
func VerifyChainFromReader(r io.Reader) (*StreamReport, error) {
	rep, _, err := verifyChain(r, chainStart{})
	return rep, err
}

// VerifyChainSegment verifies a segment of a chain that does not start at
// genesis: the next file of a rotation set. Its first record must link to
// prevHash, the trace hash of the last record before the segment, and no
// record may have a canonical version older than prevVersion, that record's
// version. The rules are otherwise those of VerifyChainFromReader; a prune
// checkpoint fails. An empty prevHash verifies a chain from genesis.
//
// The result covers the segment and its link only. Whether prevHash is the
// tail of an intact chain is for the caller to establish (SegmentTail reads
// it from the previous segment; tg verify replays the whole set).
func VerifyChainSegment(r io.Reader, prevHash, prevVersion string) (*StreamReport, error) {
	rep, _, err := verifyChain(r, chainStart{hash: prevHash, version: prevVersion})
	return rep, err
}

// SegmentTail reads the last record of a closed rotation segment and returns
// its trace hash and canonical version, the start VerifyChainSegment needs
// for the next segment. The record must be one VerifyChainFromReader accepts
// on its own terms: a decision trace whose stored hash matches its canonical
// recomputation. Its link to the records before it is not checked. The read
// is bounded by the record size limit, not by the size of the segment.
func SegmentTail(f *os.File) (hash, version string, err error) {
	st, err := f.Stat()
	if err != nil {
		return "", "", err
	}
	size := st.Size()
	window := int64(MaxTraceRecordScanBytes + 1)
	if window > size {
		window = size
	}
	buf := make([]byte, window)
	if _, err := f.ReadAt(buf, size-window); err != nil && err != io.EOF {
		return "", "", err
	}
	end := len(buf)
	for end > 0 && (buf[end-1] == '\n' || buf[end-1] == '\r' || buf[end-1] == ' ' || buf[end-1] == '\t') {
		end--
	}
	if end == 0 {
		return "", "", fmt.Errorf("the segment holds no record")
	}
	start := bytes.LastIndexByte(buf[:end], '\n') + 1
	if start == 0 && window < size {
		return "", "", fmt.Errorf("the last record exceeds %d bytes", MaxTraceRecordBytes)
	}
	rep, ver, err := verifyChain(bytes.NewReader(buf[start:end]), chainStart{any: true})
	if err != nil {
		return "", "", err
	}
	if !rep.Intact || rep.Records != 1 {
		reason := rep.FailureReason
		if reason == "" {
			reason = "not one decision record"
		}
		return "", "", fmt.Errorf("the last record of the segment: %s", reason)
	}
	return rep.Tail, ver, nil
}

// VerifyPrunedChainFromReader verifies a genesis or checkpoint-based JSONL chain.
// An empty expectedCheckpointHash accepts an unpinned checkpoint and verifies
// internal consistency only. A nonempty pin requires a matching checkpoint.
// A trusted external pin establishes checkpoint identity, not the authenticity
// of deleted content. Integrity failures return Intact false and a nil error.
func VerifyPrunedChainFromReader(r io.Reader, expectedCheckpointHash string) (*StreamReport, error) {
	rep, _, err := verifyChain(r, chainStart{pruned: true, checkpoint: expectedCheckpointHash})
	return rep, err
}

// chainStart is where a verified stream starts. The zero value is a chain
// from genesis. pruned accepts a leading prune checkpoint, pinned to
// checkpoint when that is not empty. hash and version are the tail of the
// records before a segment; any accepts any link for the first record.
type chainStart struct {
	pruned     bool
	checkpoint string
	hash       string
	version    string
	any        bool
}

// verifyChain also returns the highest canonical version it read.
func verifyChain(r io.Reader, start chainStart) (*StreamReport, string, error) {
	allowPruned, expectedCheckpointHash := start.pruned, start.checkpoint
	segment := start.hash != "" || start.any
	sc := bufio.NewScanner(r)
	// Decision traces can be large (rule_results + context_snapshot); raise
	// the scanner's per-line ceiling so big-but-valid records are not
	// silently truncated. 4 MiB is comfortably above a realistic trace.
	buf := make([]byte, 0, 1<<20)
	sc.Buffer(buf, MaxTraceRecordScanBytes)

	rep := &StreamReport{Intact: true}
	unhashedCounts, unknownCounts := map[string]int{}, map[string]int{}
	prevHash := start.hash
	var checkpoint *PruneCheckpoint
	highestVersionRank := 0
	highestVersion := ""
	if start.version != "" {
		if rank, known := canonicalTraceVersionRank(start.version); known {
			highestVersionRank, highestVersion = rank, start.version
		}
	}
	line := 0
	var scanner recordScanner
	for sc.Scan() {
		line++
		raw := sc.Bytes()
		if len(raw) > MaxTraceRecordBytes {
			return failAt(rep, line, fmt.Sprintf("record exceeds %d bytes", MaxTraceRecordBytes)), highestVersion, nil
		}
		if len(raw) == 0 {
			continue
		}

		// A line the scanner decodes is a JSON object with no top-level
		// record_type and no repeated key: IsPruneCheckpoint would say it
		// is no checkpoint and decodeTraceRecord would decode it to the
		// same trace and keys. Any other line is read the plain way.
		t, fields, scanned := scanner.decode(raw)
		isCheckpoint := false
		if !scanned {
			var err error
			isCheckpoint, err = IsPruneCheckpoint(raw)
			if err != nil {
				return failAt(rep, line, fmt.Sprintf("parse JSON: %v", err)), highestVersion, nil
			}
		}
		if isCheckpoint {
			if checkpoint != nil || rep.Records != 0 {
				return failAt(rep, line, "checkpoint must be the first and only checkpoint"), highestVersion, nil
			}
			rep.Pruned = true
			if !allowPruned {
				return failAt(rep, line, "pruned chain requires VerifyPrunedChainFromReader"), highestVersion, nil
			}
			var err error
			checkpoint, err = ParsePruneCheckpoint(raw)
			if err != nil {
				return failAt(rep, line, fmt.Sprintf("checkpoint: %v", err)), highestVersion, nil
			}
			if expectedCheckpointHash != "" && checkpoint.CheckpointHash != expectedCheckpointHash {
				return failAt(rep, line, "checkpoint_hash does not match expected checkpoint hash"), highestVersion, nil
			}
			prevHash = checkpoint.LastRemovedHash
			highestVersion = checkpoint.BoundaryCanonicalVersion
			highestVersionRank, _ = canonicalTraceVersionRank(highestVersion)
			continue
		}

		if checkpoint == nil && expectedCheckpointHash != "" {
			return failAt(rep, line, "pinned verification requires a checkpoint"), highestVersion, nil
		}

		if !scanned {
			var err error
			t, fields, err = decodeTraceRecord(raw)
			if err != nil {
				return failAt(rep, line, err.Error()), highestVersion, nil
			}
		}

		version := effectiveCanonicalTraceVersion(&t)
		if rank, known := canonicalTraceVersionRank(version); known {
			if rank < highestVersionRank {
				return failAt(rep, line, fmt.Sprintf("canonical version downgrade from %s to %s", highestVersion, version)), highestVersion, nil
			}
			if rank > highestVersionRank {
				highestVersionRank = rank
				highestVersion = version
			}
		}

		if rep.Records == 0 {
			rep.FirstTraceID = t.TraceID
			if checkpoint == nil && !segment && t.PreviousTraceHash != "" {
				return failAt(rep, line, fmt.Sprintf("genesis previous_trace_hash must be empty, got %q", t.PreviousTraceHash)), highestVersion, nil
			}
		}
		if (checkpoint != nil || rep.Records > 0 || start.hash != "") && t.PreviousTraceHash != prevHash {
			return failAt(rep, line, fmt.Sprintf("previous_trace_hash %q does not match prior tail %q", t.PreviousTraceHash, prevHash)), highestVersion, nil
		}

		// Recompute the canonical hash over the versioned projection (rule
		// results, decision_reason, agent identity, amount, and v2 applied
		// provenance). No
		// legacy-hash fallback: a 6-field hash covers only identity
		// + decision, so an attacker who knows the verifier accepts
		// legacy could forge decision_reason / rule_results /
		// amount / mode while keeping a legacy match. Single-path
		// canonical hashing is the integrity commitment.
		want, err := ComputeCanonicalTraceHash(&t)
		if err != nil {
			return failAt(rep, line, fmt.Sprintf("canonical recompute: %v", err)), highestVersion, nil
		}
		if t.TraceHash != want {
			return failAt(rep, line, fmt.Sprintf("trace_hash %q does not match canonical recomputation %q", t.TraceHash, want)), highestVersion, nil
		}
		// The hash covers the values encoding/json decoded. Check that the
		// record holds no key another JSON reader would read differently.
		unknown, unhashed, err := checkRecordFields(raw, &t, fields, version)
		if err != nil {
			return failAt(rep, line, err.Error()), highestVersion, nil
		}
		countFields(unknownCounts, unknown)
		countFields(unhashedCounts, unhashed)

		prevHash = t.TraceHash
		rep.Records++
	}
	if err := sc.Err(); err != nil {
		return failAt(rep, line, fmt.Sprintf("scan: %v", err)), highestVersion, nil
	}
	if checkpoint == nil && expectedCheckpointHash != "" {
		return failAt(rep, line, "pinned verification requires a checkpoint"), highestVersion, nil
	}
	if checkpoint != nil {
		if int64(rep.Records) != checkpoint.RetainedCount || prevHash != checkpoint.RetainedTailHash {
			return failAt(rep, line, "checkpoint retained count or tail mismatch"), highestVersion, nil
		}
		rep.Note = "Pruned chain: checkpoint is unsigned and unpinned; verifies internal consistency only, not deleted content."
		if expectedCheckpointHash != "" {
			rep.Note = "Pruned chain: checkpoint is unsigned; a trusted external pin establishes checkpoint identity only, not the authenticity of deleted content."
		}
	}
	if len(unhashedCounts) > 0 {
		rep.Note = joinNote(rep.Note, fieldCountsNote(noteUnhashedFields, unhashedCounts))
	}
	if len(unknownCounts) > 0 {
		rep.Note = joinNote(rep.Note, fieldCountsNote(noteUnknownFields, unknownCounts))
	}
	if rep.Records == 0 {
		rep.Note = joinNote(rep.Note, "No records: an empty log verifies as intact, and so does a log whose records were all deleted.")
	}
	rep.Tail = prevHash
	return rep, highestVersion, nil
}

func joinNote(note, add string) string {
	if note == "" {
		return add
	}
	return note + " " + add
}

func failAt(rep *StreamReport, line int, reason string) *StreamReport {
	rep.Intact = false
	rep.FirstFailureAt = line
	rep.FailureReason = reason
	return rep
}
