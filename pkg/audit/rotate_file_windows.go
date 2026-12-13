//go:build windows

package audit

import "golang.org/x/sys/windows"

// RenameSegment renames the active audit file to its rotated name. MoveFileEx
// with WRITE_THROUGH requests that the move reach disk before the call
// returns; the writer separately syncs the new active file.
// Contract: https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-movefileexw
func RenameSegment(from, to string) error {
	fromPtr, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	toPtr, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(fromPtr, toPtr, windows.MOVEFILE_WRITE_THROUGH)
}

// SyncDirectory is a no-op: Windows has no POSIX-style directory fsync, and
// RenameSegment supplies the write-through metadata barrier.
func SyncDirectory(string) error {
	return nil
}
