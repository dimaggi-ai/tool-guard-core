//go:build unix

package main

import (
	"os/exec"
	"syscall"
)

// hookChildProcessGroup starts cmd in a process group of its own and, when
// its context ends, kills the whole group, so a program cmd started does not
// outlive the hook. It is the technique of publishScanProcessGroup, for the
// escalation reviewer and the supervised child. cmd must come from
// exec.CommandContext; for any other cmd only the group is set.
func hookChildProcessGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	if cmd.Cancel == nil {
		return
	}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
