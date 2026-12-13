//go:build plan9 || js || wasip1

package main

import (
	"fmt"
	"os"
	"runtime"
)

func tryAuditFileLock(_ *os.File) (bool, error) {
	return false, fmt.Errorf("OS advisory file locking is unsupported on %s", runtime.GOOS)
}

func unlockAuditFile(_ *os.File) error {
	return fmt.Errorf("OS advisory file locking is unsupported on %s", runtime.GOOS)
}

// auditOpenNoBlock is added to the open flags of the audit log, so that
// opening a named pipe put at the log path returns at once instead of
// waiting for a writer. The file is then checked to be a regular file.
const auditOpenNoBlock = 0
