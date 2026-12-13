package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/pkg/audit"
)

type auditVerificationFlags struct {
	allowPruned    bool
	checkpointHash string
	expectHash     string
}

func addAuditVerificationFlags(fs *flag.FlagSet) *auditVerificationFlags {
	options := &auditVerificationFlags{}
	fs.BoolVar(&options.allowPruned, "allow-pruned", false, "accept an unsigned prune checkpoint; verify internal consistency only")
	fs.Func("checkpoint-hash", "require a checkpoint matching sha256:<64 lowercase hex>; implies -allow-pruned", func(value string) error {
		if !isSHA256Pin(value) {
			return fmt.Errorf("checkpoint hash must be sha256:<64 lowercase hex>")
		}
		options.checkpointHash = value
		return nil
	})
	fs.Func("expect-hash", "require a record with this trace_hash (sha256:<64 lowercase hex>), for example a tail_hash saved from an earlier run; detects deletion of records at the end of the log", func(value string) error {
		if !isSHA256Pin(value) {
			return fmt.Errorf("expected hash must be sha256:<64 lowercase hex>")
		}
		options.expectHash = value
		return nil
	})
	return options
}

func isSHA256Pin(value string) bool {
	digest, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil && len(digest) == 32 && value == "sha256:"+hex.EncodeToString(digest)
}

// applyExpectedHash marks an intact report as not intact when no verified
// record carries the expected trace_hash. Hash chains detect changed,
// reordered and removed-from-the-middle records on their own, but deleting
// the newest records leaves a shorter chain that is still intact; a tail hash
// saved earlier and stored elsewhere is what detects that.
func applyExpectedHash(report *audit.StreamReport, files []auditFileSnapshot, expected string) error {
	if expected == "" || !report.Intact {
		return nil
	}
	position, err := findTraceHash(files, expected)
	if err != nil {
		return err
	}
	if position < 0 {
		report.Intact = false
		report.FailureReason = fmt.Sprintf("expected trace_hash %s is not in the log: records at the end were deleted, or the hash is from another log", expected)
		return nil
	}
	note := fmt.Sprintf("expected trace_hash found at record %d of %d.", position, report.Records)
	if position == 0 {
		note = "expected trace_hash is the last record the prune checkpoint removed."
	}
	if report.Note == "" {
		report.Note = note
	} else {
		report.Note += " " + note
	}
	return nil
}

// findTraceHash returns the 1-based position of the record whose trace_hash
// is want, 0 when want is the last record a prune checkpoint removed, or -1.
// The files were already verified, so each line is one record.
func findTraceHash(files []auditFileSnapshot, want string) (int, error) {
	position := 0
	for _, snapshot := range files {
		scanner := bufio.NewScanner(io.NewSectionReader(snapshot.file, 0, snapshot.size))
		scanner.Buffer(make([]byte, 0, 1<<20), audit.MaxTraceRecordScanBytes)
		for scanner.Scan() {
			raw := scanner.Bytes()
			if len(bytes.TrimSpace(raw)) == 0 {
				continue
			}
			isCheckpoint, err := audit.IsPruneCheckpoint(raw)
			if err != nil {
				return -1, err
			}
			if isCheckpoint {
				checkpoint, err := audit.ParsePruneCheckpoint(raw)
				if err != nil {
					return -1, err
				}
				if checkpoint.LastRemovedHash == want {
					return 0, nil
				}
				continue
			}
			var record struct {
				TraceHash string `json:"trace_hash"`
			}
			if err := json.Unmarshal(raw, &record); err != nil {
				return -1, fmt.Errorf("decode %s: %w", snapshot.path, err)
			}
			position++
			if record.TraceHash == want {
				return position, nil
			}
		}
		if err := scanner.Err(); err != nil {
			return -1, fmt.Errorf("scan %s: %w", snapshot.path, err)
		}
	}
	return -1, nil
}
