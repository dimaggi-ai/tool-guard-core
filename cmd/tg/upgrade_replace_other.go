//go:build !windows

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// upgradeOwnedByCurrentUser reports whether the file described by info,
// from an Lstat of path, belongs to the user running tg. It answers false
// when it cannot tell.
func upgradeOwnedByCurrentUser(_ string, info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

// replaceExecutable renames staged over target. Both are in the same
// directory, so the rename is atomic: a process that starts target sees the
// old file or the new one, never a partial file. A running tg keeps its open
// copy of the old file until it exits.
func replaceExecutable(staged, target string) error {
	if err := os.Rename(staged, target); err != nil {
		return err
	}
	// Persist the rename. Some file systems do not support syncing a
	// directory; the rename itself has already succeeded.
	if d, err := os.Open(filepath.Dir(target)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
