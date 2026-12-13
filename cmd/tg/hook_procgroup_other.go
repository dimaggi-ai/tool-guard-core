//go:build !unix

package main

import "os/exec"

// hookChildProcessGroup keeps the default of exec.CommandContext on a system
// without process groups: the child process alone is killed when its
// context ends.
func hookChildProcessGroup(cmd *exec.Cmd) {}
