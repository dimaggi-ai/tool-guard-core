//go:build !windows

package main

import "github.com/dimaggi-ai/tool-guard-core/pkg/audit"

func renameAuditFile(from, to string) error { return audit.RenameSegment(from, to) }

// syncAuditDirectory makes the rename and creation of the replacement active
// file crash-durable on filesystems that implement directory fsync.
func syncAuditDirectory(path string) error { return audit.SyncDirectory(path) }
