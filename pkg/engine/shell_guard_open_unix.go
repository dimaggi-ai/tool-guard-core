//go:build unix

package engine

import "syscall"

// guardOpenFlags opens a file of the repository without blocking: opening a
// FIFO for reading would otherwise wait for a writer.
const guardOpenFlags = syscall.O_NONBLOCK
