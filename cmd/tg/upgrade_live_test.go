//go:build live

package main

// Live check against real GitHub and the Sigstore public-good TUF
// repository. Not part of the normal test run:
//
//	go test -tags live -run TestUpgradeLive -v ./cmd/tg/
//
// It installs the published v0.8.1 release over dummy files in a temp dir.
// HOME and the cache directory point at temp dirs, so the TUF cache and
// anything the downloaded binaries read stay out of the user's home.

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestUpgradeLiveV081(t *testing.T) {
	if _, err := upgradeAssetName(upgradeSemver{0, 8, 1}, runtime.GOOS, runtime.GOARCH); err != nil {
		t.Skip(err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	t.Setenv("LocalAppData", filepath.Join(home, "AppData"))

	dir := t.TempDir()
	tg := filepath.Join(dir, "tg"+exeSuffix())
	proxy := filepath.Join(dir, "tg-proxy"+exeSuffix())
	for _, p := range []string{tg, proxy} {
		if err := os.WriteFile(p, []byte("old\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	savedExe, savedCur := upgradeExecutable, upgradeCurrent
	t.Cleanup(func() { upgradeExecutable, upgradeCurrent = savedExe, savedCur })
	upgradeExecutable = func() (string, error) { return tg, nil }
	upgradeCurrent = func() string { return "0.8.0" }

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	var out, errb bytes.Buffer
	if code := runUpgrade(ctx, []string{"-check"}, &out, &errb); code != 0 {
		t.Fatalf("-check exit %d: %s", code, errb.String())
	}
	t.Logf("tg upgrade -check (installed 0.8.0):\n%s", out.String())

	out.Reset()
	errb.Reset()
	code := runUpgrade(ctx, []string{"-version", "v0.8.1"}, &out, &errb)
	t.Logf("tg upgrade -version v0.8.1:\nstdout:\n%s\nstderr:\n%s", out.String(), errb.String())
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(out.String(), "signed by https://github.com/dimaggi-ai/tool-guard-core/.github/workflows/release.yml@refs/tags/v0.8.1, issuer https://token.actions.githubusercontent.com") {
		t.Fatal("stdout does not report the expected signer")
	}
	cache := filepath.Join(home, ".cache", "tool-guard", "sigstore-tuf")
	if runtime.GOOS == "linux" {
		if _, err := os.Stat(cache); err != nil {
			t.Errorf("TUF cache not at %s: %v", cache, err)
		}
	}
}
