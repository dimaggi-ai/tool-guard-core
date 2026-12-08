//go:build unix

package main

import (
	"os/exec"
	"syscall"
)

// publishScanProcessGroup starts git in a process group of its own and,
// when the scan budget ends, kills the whole group, so a program git started
// does not outlive the hook.
func publishScanProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
