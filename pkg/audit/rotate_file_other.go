//go:build !windows

package audit

import "os"

// RenameSegment renames the active audit file to its rotated name.
func RenameSegment(from, to string) error {
	return os.Rename(from, to)
}

// SyncDirectory makes the rename of a rotated segment and the creation of
// the new active file crash-durable on filesystems with directory fsync.
func SyncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
