//go:build windows

package main

import "github.com/dimaggi-ai/tool-guard-core/pkg/audit"

// renameAuditFile moves with write-through (see audit.RenameSegment);
// rotateAuditLocked separately Syncs the new active file.
func renameAuditFile(from, to string) error { return audit.RenameSegment(from, to) }

// syncAuditDirectory is a no-op on Windows; see audit.SyncDirectory.
func syncAuditDirectory(path string) error { return audit.SyncDirectory(path) }
