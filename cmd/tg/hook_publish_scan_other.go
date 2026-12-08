//go:build !unix

package main

import "os/exec"

// publishOpenFlags adds no flag where FIFOs do not block an open.
const publishOpenFlags = 0

// publishScanProcessGroup keeps the default of exec.CommandContext on a
// system without process groups: the git process alone is killed when the
// scan budget ends.
func publishScanProcessGroup(cmd *exec.Cmd) {}
