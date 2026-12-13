//go:build !unix

package engine

// guardOpenFlags adds nothing where there are no FIFOs to open; the regular
// file check in guardReadGitFile still runs.
const guardOpenFlags = 0
