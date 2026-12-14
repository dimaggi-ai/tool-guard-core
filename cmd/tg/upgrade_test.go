package main

// Flow tests for tg upgrade. A local TLS server plays GitHub: the release
// API, the release downloads and the attestations API. Archives hold
// binaries built here with a release version stamped in: the real tg and
// tg-proxy in the end-to-end test and a small stub in the others. Their
// provenance is signed by sigstore-go's in-memory Sigstore with the
// release workflow's identity. Each test installs into its own temp dir; no
// test touches an installed tg.
//
// The real v0.8.1 archive (6.6 MB) is not in testdata. Its signature chain
// is checked offline by upgrade_verify_test.go against the real bundle and
// trusted root, and end to end against GitHub by upgrade_live_test.go
// (go test -tags live).

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
)

const upgradeTestTag = "v0.9.0"

func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

// buildStampedBinary builds pkg (relative to cmd/tg) with version stamped
// the way .goreleaser.yaml does.
func buildStampedBinary(t *testing.T, dir, pkg, version, out string) string {
	t.Helper()
	bin := filepath.Join(dir, out+exeSuffix())
	ldflags := fmt.Sprintf("-X main.Version=%s -X main.Commit=test -X main.BuildDate=test", version)
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", bin, pkg)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, b)
	}
	return bin
}

// buildUpgradeStub builds testdata/upgradestub, which prints the version
// line "name version (commit test, built test)" and nothing else.
func buildUpgradeStub(t *testing.T, dir, name, version, out string) string {
	t.Helper()
	bin := filepath.Join(dir, out+exeSuffix())
	ldflags := fmt.Sprintf("-X main.Name=%s -X main.Version=%s", name, version)
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", bin, "./testdata/upgradestub")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build upgradestub: %v\n%s", err, b)
	}
	return bin
}

type upgradeEntry struct {
	name    string
	body    []byte
	mode    int64
	symlink string // tar: TypeSymlink with this target; zip: ModeSymlink
	dir     bool
}

// buildUpgradeArchive compresses at flate.BestSpeed, which is faster under
// -race than the default level. The stream is still deflate, so the reader
// under test is the same.
func buildUpgradeArchive(t *testing.T, assetName string, entries []upgradeEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	if strings.HasSuffix(assetName, ".zip") {
		zw := zip.NewWriter(&buf)
		zw.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) {
			return flate.NewWriter(w, flate.BestSpeed)
		})
		for _, e := range entries {
			h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
			switch {
			case e.dir:
				h.Name = strings.TrimSuffix(e.name, "/") + "/"
				h.SetMode(fs.ModeDir | 0o755)
			case e.symlink != "":
				h.SetMode(fs.ModeSymlink | 0o777)
			default:
				h.SetMode(fs.FileMode(e.mode))
			}
			w, err := zw.CreateHeader(h)
			if err != nil {
				t.Fatal(err)
			}
			body := e.body
			if e.symlink != "" {
				body = []byte(e.symlink)
			}
			if _, err := w.Write(body); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: e.mode, Size: int64(len(e.body)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}
		switch {
		case e.dir:
			h = &tar.Header{Name: strings.TrimSuffix(e.name, "/") + "/", Mode: 0o755, Typeflag: tar.TypeDir}
		case e.symlink != "":
			h = &tar.Header{Name: e.name, Linkname: e.symlink, Mode: 0o777, Typeflag: tar.TypeSymlink}
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// fakeGitHub serves one release. Fields may be changed between requests.
type fakeGitHub struct {
	mu           sync.Mutex
	tag          string
	draft        bool
	prerelease   bool
	assets       map[string][]byte // release downloads by name
	listed       []string          // asset names in the release JSON; nil means every key of assets
	attestations map[string][]byte // by hex digest
	anyDigest    []byte            // served for any digest not in attestations
	downloads    map[string]int    // download count by asset name
	requests     []string
}

func (g *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.requests = append(g.requests, r.URL.Path)
	const repo = "/repos/dimaggi-ai/tool-guard-core"
	p := r.URL.Path
	switch {
	case p == repo+"/releases/latest" || p == repo+"/releases/tags/"+g.tag:
		names := g.listed
		if names == nil {
			for n := range g.assets {
				names = append(names, n)
			}
		}
		var assets []map[string]any
		for _, n := range names {
			assets = append(assets, map[string]any{"name": n, "size": len(g.assets[n])})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": g.tag, "draft": g.draft, "prerelease": g.prerelease, "assets": assets,
		})
	case strings.HasPrefix(p, repo+"/releases/tags/"):
		http.Error(w, `{"message":"Not Found","status":"404"}`, http.StatusNotFound)
	case strings.HasPrefix(p, "/dimaggi-ai/tool-guard-core/releases/download/"+g.tag+"/"):
		name := strings.TrimPrefix(p, "/dimaggi-ai/tool-guard-core/releases/download/"+g.tag+"/")
		body, ok := g.assets[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		g.downloads[name]++
		_, _ = w.Write(body)
	case strings.HasPrefix(p, repo+"/attestations/sha256:"):
		digest := strings.TrimPrefix(p, repo+"/attestations/sha256:")
		if body, ok := g.attestations[digest]; ok {
			_, _ = w.Write(body)
			return
		}
		if g.anyDigest != nil {
			_, _ = w.Write(g.anyDigest)
			return
		}
		http.Error(w, `{"message":"Not Found","status":"404"}`, http.StatusNotFound)
	default:
		http.NotFound(w, r)
	}
}

func (g *fakeGitHub) downloaded(name string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.downloads[name]
}

// upgradeFixture is one install directory plus a fake GitHub.
type upgradeFixture struct {
	t         *testing.T
	gh        *fakeGitHub
	vs        *testSigstore
	dir       string // install directory
	tgPath    string
	proxyPath string
	assetName string
	archive   []byte
}

const (
	oldTG    = "old tg binary\n"
	oldProxy = "old tg-proxy binary\n"
)

// bins are the stamped binaries shared by every subtest.
type upgradeBins struct {
	tg090, tg099, proxy090 []byte
}

func newUpgradeFixture(t *testing.T, bins upgradeBins, current string) *upgradeFixture {
	t.Helper()
	vs := newVirtualSigstore(t) // also turns off upgradeRequireSCT for this test

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))

	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "bin")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f := &upgradeFixture{
		t: t, vs: vs, dir: dir,
		tgPath:    filepath.Join(dir, "tg"+exeSuffix()),
		proxyPath: filepath.Join(dir, "tg-proxy"+exeSuffix()),
	}
	if err := os.WriteFile(f.tgPath, []byte(oldTG), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.proxyPath, []byte(oldProxy), 0o750); err != nil {
		t.Fatal(err)
	}

	f.assetName, err = upgradeAssetName(upgradeSemver{0, 9, 0}, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Skipf("no release archive for this platform: %v", err)
	}

	f.gh = &fakeGitHub{tag: upgradeTestTag, downloads: map[string]int{}, attestations: map[string][]byte{}}
	srv := httptest.NewTLSServer(f.gh)
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.CheckRedirect = upgradeCheckRedirect
	client.Timeout = time.Minute

	saved := struct {
		api, dl string
		client  *http.Client
		goos    string
		goarch  string
		exe     func() (string, error)
		current func() string
		tm      func(context.Context, io.Writer) (root.TrustedMaterial, error)
	}{upgradeAPIBase, upgradeDownloadBase, upgradeHTTPClient, upgradeGOOS, upgradeGOARCH, upgradeExecutable, upgradeCurrent, upgradeTrustedMaterial}
	t.Cleanup(func() {
		upgradeAPIBase, upgradeDownloadBase, upgradeHTTPClient = saved.api, saved.dl, saved.client
		upgradeGOOS, upgradeGOARCH, upgradeExecutable = saved.goos, saved.goarch, saved.exe
		upgradeCurrent, upgradeTrustedMaterial = saved.current, saved.tm
	})
	upgradeAPIBase = srv.URL
	upgradeDownloadBase = srv.URL
	upgradeHTTPClient = client
	upgradeGOOS, upgradeGOARCH = runtime.GOOS, runtime.GOARCH
	upgradeExecutable = func() (string, error) { return f.tgPath, nil }
	upgradeCurrent = func() string { return current }
	upgradeTrustedMaterial = func(context.Context, io.Writer) (root.TrustedMaterial, error) { return vs, nil }

	f.setArchive(f.releaseEntries(bins.tg090, bins.proxy090))
	return f
}

func (f *upgradeFixture) releaseEntries(tg, proxy []byte) []upgradeEntry {
	return []upgradeEntry{
		{name: "README.md", body: []byte("readme\n"), mode: 0o644},
		{name: "docs", dir: true},
		{name: "docs/tg", body: []byte("a doc that shares a binary's name\n"), mode: 0o644},
		{name: "tg" + exeSuffix(), body: tg, mode: 0o755},
		{name: "tg-proxy" + exeSuffix(), body: proxy, mode: 0o755},
	}
}

// setArchive publishes entries as the release archive with a matching
// checksums.txt and a valid attestation.
func (f *upgradeFixture) setArchive(entries []upgradeEntry) {
	f.t.Helper()
	f.archive = buildUpgradeArchive(f.t, f.assetName, entries)
	sum := sha256.Sum256(f.archive)
	sha := hex.EncodeToString(sum[:])
	spec := goodProvSpec(upgradeTestTag, provSubject{f.assetName, sha}, provSubject{upgradeChecksums, strings.Repeat("a", 64)})
	bundle := virtualBundleJSON(f.t, f.vs, upgradeExpectedSAN(upgradeTestTag), upgradeOIDCIssuer, spec.statement(f.t))
	f.gh.mu.Lock()
	defer f.gh.mu.Unlock()
	f.gh.assets = map[string][]byte{
		f.assetName:      f.archive,
		upgradeChecksums: []byte(sha + "  " + f.assetName + "\n" + strings.Repeat("b", 64) + "  other_asset.tar.gz\n"),
	}
	f.gh.attestations = map[string][]byte{sha: attestationsJSON(f.t, bundle)}
}

func (f *upgradeFixture) run(args ...string) (int, string, string) {
	f.t.Helper()
	var out, errb bytes.Buffer
	code := runUpgrade(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

// assertUntouched checks the install dir holds exactly the old files.
func (f *upgradeFixture) assertUntouched() {
	f.t.Helper()
	for path, want := range map[string]string{f.tgPath: oldTG, f.proxyPath: oldProxy} {
		got, err := os.ReadFile(path)
		if err != nil {
			f.t.Fatal(err)
		}
		if string(got) != want {
			f.t.Fatalf("%s was changed", path)
		}
	}
	f.assertNoStrays()
}

func (f *upgradeFixture) assertNoStrays() {
	f.t.Helper()
	ents, err := os.ReadDir(f.dir)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".tg-upgrade") {
			f.t.Fatalf("stray file left in %s: %s", f.dir, e.Name())
		}
	}
	if len(ents) != 2 {
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		f.t.Fatalf("%s holds %v, want only tg and tg-proxy", f.dir, names)
	}
}

func wantFail(t *testing.T, code int, stderr, want string) {
	t.Helper()
	if code == 0 {
		t.Fatalf("exit 0; want a failure mentioning %q", want)
	}
	if !strings.Contains(stderr, want) {
		t.Fatalf("stderr does not contain %q:\n%s", want, stderr)
	}
}

func TestUpgradeFlows(t *testing.T) {
	if testing.Short() {
		t.Skip("builds tg and tg-proxy")
	}
	work := t.TempDir()
	read := func(p string) []byte {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// The end-to-end subtest installs the real tg and tg-proxy. The other
	// subtests use the stub, which prints the same version line at about a
	// twentieth of the size: each subtest builds, hashes and unpacks its own
	// archive, and with the real binaries under -race that took most of the
	// package's 10-minute test timeout on CI.
	realBins := upgradeBins{
		tg090:    read(buildStampedBinary(t, work, ".", "0.9.0", "tg090")),
		proxy090: read(buildStampedBinary(t, work, "../tg-proxy", "0.9.0", "proxy090")),
	}
	bins := upgradeBins{
		tg090:    read(buildUpgradeStub(t, work, "tg", "0.9.0", "stub-tg090")),
		tg099:    read(buildUpgradeStub(t, work, "tg", "0.9.9", "stub-tg099")),
		proxy090: read(buildUpgradeStub(t, work, "tg-proxy", "0.9.0", "stub-proxy090")),
	}

	t.Run("upgrades tg and tg-proxy end to end", func(t *testing.T) {
		bins := realBins
		f := newUpgradeFixture(t, bins, "0.8.1")
		// Run through a symlink, as a package manager install would.
		if runtime.GOOS != "windows" {
			link := filepath.Join(t.TempDir(), "tg")
			if err := os.Symlink(f.tgPath, link); err != nil {
				t.Fatal(err)
			}
			upgradeExecutable = func() (string, error) { return link, nil }
		}
		code, out, errb := f.run()
		if code != 0 {
			t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errb)
		}
		t.Logf("stdout:\n%s", out)
		for _, want := range []string{
			"Checksum matches checksums.txt: sha256:",
			"Sigstore provenance verified: signed by " + upgradeExpectedSAN(upgradeTestTag) + ", issuer " + upgradeOIDCIssuer,
			"Replaced " + f.tgPath + ": v0.8.1 -> v0.9.0",
			"Replaced " + f.proxyPath + ": v0.8.1 -> v0.9.0",
			"Next:\n  1. Run: tg protect claude -apply\n",
			"  2. Run: tg lint -policy FILE\n",
			"  3. Restart Claude Code.\n",
			"  4. Run: tg status claude\n",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("stdout lacks %q", want)
			}
		}
		if !bytes.Equal(read(f.tgPath), bins.tg090) || !bytes.Equal(read(f.proxyPath), bins.proxy090) {
			t.Fatal("installed files are not the release binaries")
		}
		if runtime.GOOS != "windows" {
			for path, want := range map[string]fs.FileMode{f.tgPath: 0o755, f.proxyPath: 0o750} {
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != want {
					t.Errorf("%s mode = %v, want %v", path, info.Mode().Perm(), want)
				}
			}
		}
		f.assertNoStrays()
		v, err := exec.Command(f.tgPath, "version").Output()
		if err != nil || !strings.HasPrefix(string(v), "tg 0.9.0 ") {
			t.Fatalf("installed tg version = %q, %v", v, err)
		}
	})

	t.Run("staging files left by a killed run are removed", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		stale := filepath.Join(f.dir, ".tg-upgrade-123456")
		fresh := filepath.Join(f.dir, ".tg-upgrade-654321")
		for _, p := range []string{stale, fresh} {
			if err := os.WriteFile(p, []byte("partial binary"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		old := time.Now().Add(-2 * time.Hour)
		if err := os.Chtimes(stale, old, old); err != nil {
			t.Fatal(err)
		}
		code, out, errb := f.run()
		if code != 0 {
			t.Fatalf("exit %d: %s", code, errb)
		}
		if _, err := os.Lstat(stale); err == nil {
			t.Errorf("%s (2 hours old) was not removed", stale)
		}
		if _, err := os.Lstat(fresh); err != nil {
			t.Errorf("%s (new, may belong to a running upgrade) was removed: %v", fresh, err)
		}
		if !strings.Contains(out, "Removed "+stale) {
			t.Errorf("stdout does not report the removal:\n%s", out)
		}
	})

	t.Run("without tg-proxy only tg is replaced", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		if err := os.Remove(f.proxyPath); err != nil {
			t.Fatal(err)
		}
		code, out, errb := f.run()
		if code != 0 {
			t.Fatalf("exit %d: %s", code, errb)
		}
		if strings.Contains(out, "Replaced "+f.proxyPath) {
			t.Errorf("stdout reports replacing tg-proxy:\n%s", out)
		}
		if _, err := os.Stat(f.proxyPath); err == nil {
			t.Error("tg-proxy was created")
		}
	})

	t.Run("-version installs the pinned release", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		code, _, errb := f.run("-version", "v0.9.0")
		if code != 0 {
			t.Fatalf("exit %d: %s", code, errb)
		}
	})

	t.Run("-version of a missing release", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		code, _, errb := f.run("-version", "v0.9.1")
		wantFail(t, code, errb, "release v0.9.1 does not exist in https://github.com/dimaggi-ai/tool-guard-core")
		f.assertUntouched()
	})

	t.Run("checksum mismatch", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		f.gh.assets[upgradeChecksums] = []byte(strings.Repeat("0", 64) + "  " + f.assetName + "\n")
		code, _, errb := f.run()
		wantFail(t, code, errb, "checksum mismatch for "+f.assetName)
		wantFail(t, code, errb, "Nothing was installed.")
		f.assertUntouched()
	})

	t.Run("archive and checksums replaced together", func(t *testing.T) {
		// An attacker who controls the download serves a different archive
		// with a matching checksums.txt. The attestations GitHub holds are
		// for the genuine digest, so the bundle does not cover this one.
		f := newUpgradeFixture(t, bins, "0.8.1")
		genuine := f.gh.attestations
		f.setArchive(f.releaseEntries(bins.tg090, []byte("#!/bin/sh\necho tg-proxy 0.9.0\n")))
		f.gh.attestations = map[string][]byte{}
		for _, b := range genuine {
			f.gh.anyDigest = b
		}
		code, _, errb := f.run()
		wantFail(t, code, errb, "Sigstore verification failed for "+f.assetName)
		wantFail(t, code, errb, "digest")
		f.assertUntouched()
	})

	t.Run("no attestation (404)", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		f.gh.attestations = map[string][]byte{}
		code, _, errb := f.run()
		wantFail(t, code, errb, "https://github.com/dimaggi-ai/tool-guard-core has no attestation for sha256:")
		f.assertUntouched()
	})

	t.Run("no attestation (empty list)", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		f.gh.attestations = map[string][]byte{}
		f.gh.anyDigest = []byte(`{"attestations":[]}`)
		code, _, errb := f.run()
		wantFail(t, code, errb, "has no attestation for sha256:")
		f.assertUntouched()
	})

	t.Run("attestation signed by another identity", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		sum := sha256.Sum256(f.archive)
		sha := hex.EncodeToString(sum[:])
		spec := goodProvSpec(upgradeTestTag, provSubject{f.assetName, sha})
		forged := virtualBundleJSON(t, f.vs, "https://github.com/attacker/tool-guard-core/.github/workflows/release.yml@refs/tags/v0.9.0", upgradeOIDCIssuer, spec.statement(t))
		f.gh.attestations = map[string][]byte{sha: attestationsJSON(t, forged)}
		code, _, errb := f.run()
		wantFail(t, code, errb, "attestation 1: ")
		wantFail(t, code, errb, "expected SAN value")
		f.assertUntouched()
	})

	t.Run("one good attestation among bad ones is enough", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		sum := sha256.Sum256(f.archive)
		sha := hex.EncodeToString(sum[:])
		spec := goodProvSpec(upgradeTestTag, provSubject{f.assetName, sha})
		forged := virtualBundleJSON(t, f.vs, upgradeExpectedSAN(upgradeTestTag), "https://accounts.google.com", spec.statement(t))
		good := virtualBundleJSON(t, f.vs, upgradeExpectedSAN(upgradeTestTag), upgradeOIDCIssuer, spec.statement(t))
		f.gh.attestations = map[string][]byte{sha: attestationsJSON(t, forged, good)}
		code, _, errb := f.run()
		if code != 0 {
			t.Fatalf("exit %d: %s", code, errb)
		}
	})

	t.Run("downgrade without -allow-downgrade", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "1.0.0")
		code, _, errb := f.run()
		wantFail(t, code, errb, "v0.9.0 is older than the installed v1.0.0; pass -allow-downgrade")
		if n := f.gh.downloaded(f.assetName) + f.gh.downloaded(upgradeChecksums); n != 0 {
			t.Errorf("%d downloads before refusing the downgrade", n)
		}
		f.assertUntouched()
	})

	t.Run("downgrade with -allow-downgrade", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "1.0.0")
		code, out, errb := f.run("-allow-downgrade")
		if code != 0 {
			t.Fatalf("exit %d: %s", code, errb)
		}
		if !strings.Contains(out, "v1.0.0 -> v0.9.0") {
			t.Errorf("stdout:\n%s", out)
		}
	})

	t.Run("already at the target", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.9.0")
		code, out, _ := f.run()
		if code != 0 || !strings.Contains(out, "tg is already at v0.9.0. Nothing to do.") {
			t.Fatalf("exit %d, stdout:\n%s", code, out)
		}
		if f.gh.downloaded(f.assetName) != 0 {
			t.Error("archive downloaded")
		}
		f.assertUntouched()
	})

	t.Run("dev build needs -version or -force", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "(devel)")
		code, _, errb := f.run()
		if code != 2 || !strings.Contains(errb, `this tg reports version "(devel)", which is not a release version`) {
			t.Fatalf("exit %d, stderr:\n%s", code, errb)
		}
		if len(f.gh.requests) != 0 {
			t.Errorf("requests sent: %v", f.gh.requests)
		}
		f.assertUntouched()
		code, out, errb := f.run("-force")
		if code != 0 || !strings.Contains(out, "(devel) -> v0.9.0") {
			t.Fatalf("-force: exit %d\n%s\n%s", code, out, errb)
		}
	})

	t.Run("-check downloads nothing", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		code, out, errb := f.run("-check")
		if code != 0 {
			t.Fatalf("exit %d: %s", code, errb)
		}
		want := "installed: v0.8.1\navailable: v0.9.0\nupgrade: yes (run tg upgrade)\n"
		if out != want {
			t.Fatalf("stdout = %q, want %q", out, want)
		}
		if f.gh.downloaded(f.assetName)+f.gh.downloaded(upgradeChecksums) != 0 {
			t.Error("-check downloaded a release file")
		}
		f.assertUntouched()
	})

	t.Run("missing platform asset", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		f.gh.listed = []string{upgradeChecksums, "tool-guard-core_0.9.0_plan9_amd64.tar.gz"}
		code, _, errb := f.run()
		wantFail(t, code, errb, fmt.Sprintf("release v0.9.0 has no archive for %s/%s (looked for %s)", runtime.GOOS, runtime.GOARCH, f.assetName))
		f.assertUntouched()
	})

	t.Run("unsupported platform", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		upgradeGOARCH = "riscv64"
		code, _, errb := f.run()
		wantFail(t, code, errb, "no release archive is published for "+runtime.GOOS+"/riscv64")
		f.assertUntouched()
	})

	t.Run("prerelease refused", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		f.gh.prerelease = true
		code, _, errb := f.run()
		wantFail(t, code, errb, "is a draft or a prerelease")
		f.assertUntouched()
	})

	t.Run("archive with a traversal entry", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		entries := append(f.releaseEntries(bins.tg090, bins.proxy090), upgradeEntry{name: "../tg", body: []byte("evil"), mode: 0o755})
		f.setArchive(entries)
		code, _, errb := f.run()
		wantFail(t, code, errb, `has an entry with an unsafe path "../tg"`)
		f.assertUntouched()
		if _, err := os.Stat(filepath.Join(filepath.Dir(f.dir), "tg")); err == nil {
			t.Fatal("traversal entry was written")
		}
	})

	t.Run("archive with a symlink entry", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		entries := []upgradeEntry{
			{name: "tg" + exeSuffix(), symlink: "/bin/sh"},
			{name: "tg-proxy" + exeSuffix(), body: bins.proxy090, mode: 0o755},
		}
		f.setArchive(entries)
		code, _, errb := f.run()
		wantFail(t, code, errb, `has a link entry "tg`)
		f.assertUntouched()
	})

	t.Run("archive without tg-proxy", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		f.setArchive([]upgradeEntry{{name: "tg" + exeSuffix(), body: bins.tg090, mode: 0o755}})
		code, _, errb := f.run()
		wantFail(t, code, errb, "does not contain tg-proxy")
		f.assertUntouched()
	})

	t.Run("smoke test reports the wrong version", func(t *testing.T) {
		f := newUpgradeFixture(t, bins, "0.8.1")
		f.setArchive(f.releaseEntries(bins.tg099, bins.proxy090))
		code, _, errb := f.run()
		wantFail(t, code, errb, `the new tg reports version "0.9.9", expected 0.9.0`)
		f.assertUntouched()
	})

	t.Run("tg-proxy that is a symlink is refused", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need privileges on Windows")
		}
		f := newUpgradeFixture(t, bins, "0.8.1")
		other := filepath.Join(t.TempDir(), "tg-proxy")
		if err := os.WriteFile(other, []byte(oldProxy), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(f.proxyPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(other, f.proxyPath); err != nil {
			t.Fatal(err)
		}
		code, _, errb := f.run()
		wantFail(t, code, errb, f.proxyPath+" is not a regular file")
		if f.gh.downloaded(f.assetName) != 0 {
			t.Error("archive downloaded")
		}
	})

	t.Run("unwritable install directory", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("needs a non-root Unix user")
		}
		f := newUpgradeFixture(t, bins, "0.8.1")
		if err := os.Chmod(f.dir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(f.dir, 0o755) })
		code, _, errb := f.run()
		wantFail(t, code, errb, "cannot write to "+f.dir+", which holds "+f.tgPath+": permission denied. tg upgrade never uses sudo")
		if f.gh.downloaded(f.assetName) != 0 {
			t.Error("archive downloaded")
		}
		f.assertUntouched()
	})
}

func TestUpgradeRemoveStaleFiles(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	old := now.Add(-2 * time.Hour)
	write := func(name string, mtime time.Time) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
		return p
	}
	staleBinary := write(".tg-upgrade-1111", old)
	staleProbe := write(".tg-upgrade-probe-2222", old)
	fresh := write(".tg-upgrade-3333", now.Add(-10*time.Minute))
	unrelated := write(".tg-other-4444", old)
	installed := write("tg", old)

	outside := t.TempDir()
	linkTarget := filepath.Join(outside, "victim")
	if err := os.WriteFile(linkTarget, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, ".tg-upgrade-link")
	symlinked := true
	if err := os.Symlink(linkTarget, link); err != nil {
		symlinked = false
		t.Logf("no symlink case: %v", err)
	}
	subdir := filepath.Join(dir, ".tg-upgrade-dir")
	if err := os.Mkdir(subdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subdir, "inside"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(subdir, old, old); err != nil {
		t.Fatal(err)
	}

	removed := removeStaleUpgradeFiles(dir, now)
	want := map[string]bool{staleBinary: true, staleProbe: true}
	if len(removed) != len(want) {
		t.Fatalf("removed %q, want %d files", removed, len(want))
	}
	for _, p := range removed {
		if !want[p] {
			t.Errorf("removed %s", p)
		}
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s still exists (%v)", p, err)
		}
	}
	for _, p := range []string{fresh, unrelated, installed, subdir, filepath.Join(subdir, "inside"), linkTarget} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s was removed: %v", p, err)
		}
	}
	if symlinked {
		if _, err := os.Lstat(link); err != nil {
			t.Errorf("symlink %s was removed: %v", link, err)
		}
	}
	if b, err := os.ReadFile(linkTarget); err != nil || string(b) != "keep me" {
		t.Errorf("symlink target changed: %q, %v", b, err)
	}

	// Two days later everything is old, including the symlink itself (Lstat
	// reports its own time). Only the regular file goes.
	later := removeStaleUpgradeFiles(dir, now.Add(48*time.Hour))
	if len(later) != 1 || later[0] != fresh {
		t.Fatalf("two days later removed %q, want only %s", later, fresh)
	}
	if symlinked {
		if _, err := os.Lstat(link); err != nil {
			t.Errorf("symlink %s was removed: %v", link, err)
		}
	}
	if b, err := os.ReadFile(linkTarget); err != nil || string(b) != "keep me" {
		t.Errorf("symlink target changed: %q, %v", b, err)
	}
	if _, err := os.Lstat(subdir); err != nil {
		t.Errorf("directory %s was removed: %v", subdir, err)
	}

	// A directory that cannot be read removes nothing and does not fail.
	if got := removeStaleUpgradeFiles(filepath.Join(dir, "missing"), now); len(got) != 0 {
		t.Errorf("removed %q from a missing directory", got)
	}
}

func TestUpgradeArgumentErrors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-version", "0.9"}, `-version "0.9" is not a release version`},
		{[]string{"-version", "v0.9.0-rc1"}, "is not a release version"},
		{[]string{"extra"}, "extra"},
	} {
		var out, errb bytes.Buffer
		code := runUpgrade(context.Background(), tc.args, &out, &errb)
		if code != 2 || !strings.Contains(errb.String(), tc.want) {
			t.Errorf("%v: exit %d, stderr %q", tc.args, code, errb.String())
		}
	}
}

func TestUpgradeChecksumFor(t *testing.T) {
	a := strings.Repeat("a", 64)
	b := strings.Repeat("b", 64)
	for _, tc := range []struct {
		sums, want, err string
	}{
		{a + "  x.tar.gz\n" + b + "  y.tar.gz\n", b, ""},
		{a + "  x.tar.gz\n", "", "does not list y.tar.gz"},
		{a + "  y.tar.gz\n" + b + "  y.tar.gz\n", "", "lists y.tar.gz twice"},
		{strings.ToUpper(b) + "  y.tar.gz\n", "", "line 1 is malformed"},
		{b + " y.tar.gz\n", "", "line 1 is malformed"},
		{b + "  y.tar.gz extra\n", "", "line 1 is malformed"},
	} {
		got, err := checksumFor([]byte(tc.sums), "y.tar.gz")
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%q: err = %v, want %q", tc.sums, err, tc.err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%q: got %q, %v", tc.sums, got, err)
		}
	}
}

func TestUpgradeGetRefusesPlainHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	if _, err := upgradeGet(context.Background(), srv.URL+"/x", 10); err == nil || !strings.Contains(err.Error(), "refusing non-HTTPS URL") {
		t.Fatalf("err = %v", err)
	}
}

func TestUpgradeGetRefusesRedirectToHTTP(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("x")) }))
	defer plain.Close()
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/x", http.StatusFound)
	}))
	defer tls.Close()
	saved := upgradeHTTPClient
	defer func() { upgradeHTTPClient = saved }()
	client := tls.Client()
	client.CheckRedirect = upgradeCheckRedirect
	upgradeHTTPClient = client
	if _, err := upgradeGet(context.Background(), tls.URL+"/x", 10); err == nil || !strings.Contains(err.Error(), "refusing redirect to non-HTTPS URL") {
		t.Fatalf("err = %v", err)
	}
}

func TestUpgradeGetSizeLimit(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		// No Content-Length: stream 11 bytes so the read limit, not the
		// header check, must catch it.
		fl := w.(http.Flusher)
		for i := 0; i < 11; i++ {
			_, _ = w.Write([]byte("x"))
			fl.Flush()
		}
	}))
	defer srv.Close()
	saved := upgradeHTTPClient
	defer func() { upgradeHTTPClient = saved }()
	upgradeHTTPClient = srv.Client()
	if _, err := upgradeGet(context.Background(), srv.URL+"/x", 10); err == nil || !strings.Contains(err.Error(), "more than the 10-byte limit") {
		t.Fatalf("err = %v", err)
	}
	if b, err := upgradeGet(context.Background(), srv.URL+"/x", 11); err != nil || len(b) != 11 {
		t.Fatalf("limit 11: %d bytes, %v", len(b), err)
	}
}

func TestUpgradeZipArchiveChecks(t *testing.T) {
	dir := t.TempDir()
	targets := []upgradeTarget{{name: "tg.exe", path: filepath.Join(dir, "tg.exe"), mode: 0o755}}
	const asset = "tool-guard-core_0.9.0_windows_amd64.zip"
	for _, tc := range []struct {
		name    string
		entries []upgradeEntry
		want    string
	}{
		{"ok", []upgradeEntry{{name: "docs", dir: true}, {name: "docs/tg.exe", body: []byte("doc"), mode: 0o644}, {name: "tg.exe", body: []byte("new"), mode: 0o755}}, ""},
		{"traversal", []upgradeEntry{{name: "../tg.exe", body: []byte("x"), mode: 0o755}}, "unsafe path"},
		{"absolute", []upgradeEntry{{name: "/tg.exe", body: []byte("x"), mode: 0o755}}, "unsafe path"},
		{"backslash", []upgradeEntry{{name: `..\tg.exe`, body: []byte("x"), mode: 0o755}}, "unsafe path"},
		{"symlink", []upgradeEntry{{name: "tg.exe", symlink: "C:/Windows/System32/cmd.exe"}}, "link entry"},
		{"duplicate", []upgradeEntry{{name: "tg.exe", body: []byte("a"), mode: 0o755}, {name: "./tg.exe", body: []byte("b"), mode: 0o755}}, "holds tg.exe twice"},
		{"missing", []upgradeEntry{{name: "README.md", body: []byte("x"), mode: 0o644}}, "does not contain tg.exe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set, err := stageUpgradeBinaries(buildUpgradeArchive(t, asset, tc.entries), asset, targets)
			defer set.cleanup()
			if tc.want == "" {
				if err != nil || len(set.files) != 1 {
					t.Fatalf("err = %v, files = %d", err, len(set.files))
				}
				got, _ := os.ReadFile(set.files[0].staged)
				if string(got) != "new" {
					t.Fatalf("staged %q", got)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("staging files left behind: %v", ents)
	}
}

func TestUpgradeTarArchiveChecks(t *testing.T) {
	dir := t.TempDir()
	targets := []upgradeTarget{{name: "tg", path: filepath.Join(dir, "tg"), mode: 0o755}}
	const asset = "tool-guard-core_0.9.0_linux_amd64.tar.gz"
	for _, tc := range []struct {
		name    string
		entries []upgradeEntry
		want    string
	}{
		{"nested traversal", []upgradeEntry{{name: "docs/../../tg", body: []byte("x"), mode: 0o755}}, "unsafe path"},
		{"absolute", []upgradeEntry{{name: "/usr/local/bin/tg", body: []byte("x"), mode: 0o755}}, "unsafe path"},
		{"symlink elsewhere", []upgradeEntry{{name: "docs/link", symlink: "/etc/passwd"}, {name: "tg", body: []byte("x"), mode: 0o755}}, "link entry"},
		{"duplicate", []upgradeEntry{{name: "tg", body: []byte("a"), mode: 0o755}, {name: "./tg", body: []byte("b"), mode: 0o755}}, "holds tg twice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set, err := stageUpgradeBinaries(buildUpgradeArchive(t, asset, tc.entries), asset, targets)
			defer set.cleanup()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("staging files left behind: %v", ents)
	}
}
