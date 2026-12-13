//go:build !integration

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestMain removes the tg binary the example hook tests build once per test
// binary. integration_test.go has its own TestMain that does the same.
func TestMain(m *testing.M) {
	code := m.Run()
	if exampleHooksTgPath != "" {
		os.RemoveAll(filepath.Dir(exampleHooksTgPath))
	}
	os.Exit(code)
}
