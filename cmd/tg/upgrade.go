package main

// ── tg upgrade ─────────────────────────────────────────────────────────────
//
// Replaces this tg binary, and tg-proxy when it sits in the same directory,
// with a published GitHub release for this OS and architecture. Nothing is
// installed until every check below has passed:
//
//  1. the release archive's SHA-256 matches checksums.txt;
//  2. a Sigstore bundle for that SHA-256 verifies against the Sigstore
//     public-good trusted root, with a transparency-log entry, a verified
//     timestamp (the log's signed entry timestamp, or an RFC 3161 timestamp
//     for Rekor v2 entries) and an embedded certificate timestamp
//     (upgrade_verify.go);
//  3. the signing certificate was issued to this repository's release
//     workflow for the exact target tag, by GitHub Actions' OIDC issuer, for
//     a tag push on a GitHub-hosted runner, with this repository's and its
//     owner's numeric IDs;
//  4. the signed statement is SLSA provenance v1 naming the archive by
//     name and digest, built by that workflow at that tag;
//  5. the extracted tg reports the target version when run.
//
// The repository, workflow and issuer are constants. No flag, environment
// variable or file widens them. The endpoints are unexported package
// variables so tests can point them at a local TLS server.

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	upgradeRepoOwner    = "dimaggi-ai"
	upgradeRepoName     = "tool-guard-core"
	upgradeRepoURL      = "https://github.com/" + upgradeRepoOwner + "/" + upgradeRepoName
	upgradeWorkflowPath = ".github/workflows/release.yml"
	upgradeOIDCIssuer   = "https://token.actions.githubusercontent.com"
	// GitHub's numeric IDs of the repository and of its owner. They stay
	// with the repository through renames and are not given to a new
	// repository or account that takes over a name in upgradeRepoURL.
	upgradeRepoID      = "1264439507"
	upgradeRepoOwnerID = "317975924"
	upgradeProjectName = "tool-guard-core"
	upgradeChecksums   = "checksums.txt"

	// Size limits. The 0.8.1 archives are 6-7 MB and each binary 7-8 MB.
	upgradeMaxReleaseJSON      = 4 << 20
	upgradeMaxChecksums        = 64 << 10
	upgradeMaxAttestationsJSON = 8 << 20
	upgradeMaxArchive          = 256 << 20
	upgradeMaxBinary           = 256 << 20
	upgradeMaxUncompressed     = 1 << 30

	upgradeTimeout      = 10 * time.Minute
	upgradeSmokeTimeout = 30 * time.Second
)

// Endpoints and platform. Tests replace them; nothing else does.
var (
	upgradeAPIBase      = "https://api.github.com"
	upgradeDownloadBase = "https://github.com"
	upgradeHTTPClient   = &http.Client{Timeout: 5 * time.Minute, CheckRedirect: upgradeCheckRedirect}
	upgradeGOOS         = runtime.GOOS
	upgradeGOARCH       = runtime.GOARCH
	upgradeExecutable   = os.Executable
	upgradeCurrent      = resolvedEngineVersion
)

var upgradeTagPattern = regexp.MustCompile(`^v?(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

type upgradeSemver [3]int

func parseUpgradeSemver(s string) (upgradeSemver, bool) {
	m := upgradeTagPattern.FindStringSubmatch(s)
	if m == nil {
		return upgradeSemver{}, false
	}
	var v upgradeSemver
	for i := range v {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return upgradeSemver{}, false
		}
		v[i] = n
	}
	return v, true
}

func (v upgradeSemver) String() string { return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]) }
func (v upgradeSemver) Tag() string    { return "v" + v.String() }

func (v upgradeSemver) compare(o upgradeSemver) int {
	for i := range v {
		if v[i] != o[i] {
			if v[i] < o[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func cmdUpgrade(args []string) int {
	ctx, cancel := context.WithTimeout(context.Background(), upgradeTimeout)
	defer cancel()
	return runUpgrade(ctx, args, os.Stdout, os.Stderr)
}

func runUpgrade(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	fs.SetOutput(stderr)
	check := fs.Bool("check", false, "report the installed and the available version, and download nothing else")
	want := fs.String("version", "", "install this release (vX.Y.Z) instead of the latest one")
	allowDowngrade := fs.Bool("allow-downgrade", false, "allow installing a release older than the installed version")
	force := fs.Bool("force", false, "install even when this build has no release version, or reinstall the installed version")
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage: tg upgrade [-check] [-version vX.Y.Z] [-allow-downgrade] [-force]

Replaces this tg binary, and tg-proxy when it is in the same directory, with
the GitHub release of `+upgradeRepoOwner+"/"+upgradeRepoName+` for this OS and
architecture. It installs nothing unless the archive matches checksums.txt and
its Sigstore build provenance names this repository's release workflow at the
release tag. It never uses sudo.

A tg built from source has no release version. Pass -version vX.Y.Z or
-force to replace it.

After an upgrade:`+strings.TrimPrefix(upgradeNextSteps, "\nNext:")+`
Flags:
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return flagParseExit(err)
	}
	if extraArguments(fs, stderr, "upgrade") {
		return 2
	}

	var requested upgradeSemver
	if *want != "" {
		v, ok := parseUpgradeSemver(*want)
		if !ok {
			fmt.Fprintf(stderr, "upgrade: -version %q is not a release version; use the form v0.9.0\n", *want)
			return 2
		}
		requested = v
	}

	currentText := upgradeCurrent()
	current, currentIsRelease := parseUpgradeSemver(currentText)
	if !currentIsRelease && !*check && *want == "" && !*force {
		fmt.Fprintf(stderr, "upgrade: this tg reports version %q, which is not a release version, so it cannot be compared with a release.\nPass -version vX.Y.Z to install that release, or -force to install the latest release.\n", currentText)
		return 2
	}

	rel, err := fetchUpgradeRelease(ctx, *want != "", requested)
	if err != nil {
		fmt.Fprintln(stderr, "upgrade:", err)
		return 1
	}
	target := rel.version

	order := 0
	if currentIsRelease {
		order = current.compare(target)
	}

	if *check {
		installed := currentText
		if currentIsRelease {
			installed = current.Tag()
		}
		fmt.Fprintf(stdout, "installed: %s\n", installed)
		fmt.Fprintf(stdout, "available: %s\n", target.Tag())
		switch {
		case !currentIsRelease:
			fmt.Fprintln(stdout, "upgrade: unknown (this build has no release version)")
		case order < 0:
			fmt.Fprintf(stdout, "upgrade: yes (run tg upgrade%s)\n", versionFlagHint(*want, target))
		case order == 0:
			fmt.Fprintln(stdout, "upgrade: no (already at this version)")
		default:
			fmt.Fprintln(stdout, "upgrade: no (the available version is older; installing it needs -allow-downgrade)")
		}
		return 0
	}

	if currentIsRelease {
		if order == 0 && !*force {
			fmt.Fprintf(stdout, "tg is already at %s. Nothing to do.\n", target.Tag())
			return 0
		}
		if order > 0 && !*allowDowngrade {
			fmt.Fprintf(stderr, "upgrade: %s is older than the installed %s; pass -allow-downgrade to install it anyway\n", target.Tag(), current.Tag())
			return 1
		}
	}

	assetName, err := upgradeAssetName(target, upgradeGOOS, upgradeGOARCH)
	if err != nil {
		fmt.Fprintln(stderr, "upgrade:", err)
		return 1
	}
	asset, ok := rel.assets[assetName]
	if !ok {
		fmt.Fprintf(stderr, "upgrade: release %s has no archive for %s/%s (looked for %s)\n", target.Tag(), upgradeGOOS, upgradeGOARCH, assetName)
		return 1
	}
	if asset.Size > upgradeMaxArchive {
		fmt.Fprintf(stderr, "upgrade: %s is %d bytes, more than the %d-byte limit\n", assetName, asset.Size, upgradeMaxArchive)
		return 1
	}
	if _, ok := rel.assets[upgradeChecksums]; !ok {
		fmt.Fprintf(stderr, "upgrade: release %s has no %s\n", target.Tag(), upgradeChecksums)
		return 1
	}

	targets, err := upgradeTargets(upgradeGOOS)
	if err != nil {
		fmt.Fprintln(stderr, "upgrade:", err)
		return 1
	}

	fmt.Fprintf(stdout, "Downloading %s (%s)\n", assetName, target.Tag())
	sums, err := upgradeGet(ctx, upgradeDownloadURL(target, upgradeChecksums), upgradeMaxChecksums)
	if err != nil {
		fmt.Fprintln(stderr, "upgrade:", err)
		return 1
	}
	wantSum, err := checksumFor(sums, assetName)
	if err != nil {
		fmt.Fprintln(stderr, "upgrade:", err)
		return 1
	}
	archive, err := upgradeGet(ctx, upgradeDownloadURL(target, assetName), upgradeMaxArchive)
	if err != nil {
		fmt.Fprintln(stderr, "upgrade:", err)
		return 1
	}
	digest := sha256.Sum256(archive)
	gotSum := hex.EncodeToString(digest[:])
	if gotSum != wantSum {
		fmt.Fprintf(stderr, "upgrade: checksum mismatch for %s: %s lists sha256:%s, the downloaded file is sha256:%s. Nothing was installed.\n", assetName, upgradeChecksums, wantSum, gotSum)
		return 1
	}
	fmt.Fprintf(stdout, "Checksum matches %s: sha256:%s\n", upgradeChecksums, gotSum)

	prov, err := verifyUpgradeProvenance(ctx, digest[:], assetName, target, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "upgrade: Sigstore verification failed for %s: %v. Nothing was installed.\n", assetName, err)
		return 1
	}
	fmt.Fprintf(stdout, "Sigstore provenance verified: signed by %s, issuer %s, timestamped by the %s at %s\n",
		prov.san, prov.issuer, prov.timestampSource, prov.timestamp.UTC().Format(time.RFC3339))

	for _, removed := range removeStaleUpgradeFiles(filepath.Dir(targets[0].path), time.Now()) {
		fmt.Fprintf(stdout, "Removed %s, left by an earlier tg upgrade that did not finish\n", removed)
	}

	staged, err := stageUpgradeBinaries(archive, assetName, targets)
	defer staged.cleanup()
	if err != nil {
		fmt.Fprintf(stderr, "upgrade: %v. Nothing was installed.\n", err)
		return 1
	}
	for _, s := range staged.files {
		if err := smokeTestUpgradeBinary(ctx, s.staged, s.name, target); err != nil {
			fmt.Fprintf(stderr, "upgrade: %v. Nothing was installed.\n", err)
			return 1
		}
	}

	// Replace tg-proxy first and tg last, so a failure leaves the tg that
	// can re-run this command in place.
	for i := len(staged.files) - 1; i >= 0; i-- {
		s := staged.files[i]
		if err := replaceExecutable(s.staged, s.target); err != nil {
			fmt.Fprintf(stderr, "upgrade: replace %s: %v\n", s.target, err)
			if i < len(staged.files)-1 {
				fmt.Fprintln(stderr, "upgrade: some files were already replaced; run tg upgrade again")
			} else {
				fmt.Fprintln(stderr, "upgrade: nothing was installed")
			}
			return 1
		}
		s.committed = true
		staged.files[i] = s
	}

	from := currentText
	if currentIsRelease {
		from = current.Tag()
	}
	for _, s := range staged.files {
		fmt.Fprintf(stdout, "Replaced %s: %s -> %s\n", s.target, from, target.Tag())
	}
	fmt.Fprint(stdout, upgradeNextSteps)
	return 0
}

// upgradeNextSteps is printed after a successful upgrade and repeated in
// "tg upgrade -h". The managed hook keeps the arguments the old version
// wrote, and a new version can reject a policy the old one loaded.
const upgradeNextSteps = `
Next:
  1. Run: tg protect claude -apply
     This rewrites the hook with this version's arguments.
  2. Run: tg lint -policy FILE
     Do this for each policy file you pass to the hook with -policy or -policy-dir.
  3. Restart Claude Code.
  4. Run: tg status claude
     It prints "protected":true and exits 0.
`

func versionFlagHint(want string, target upgradeSemver) string {
	if want == "" {
		return ""
	}
	return " -version " + target.Tag()
}

// ── release lookup ─────────────────────────────────────────────────────────

type upgradeAsset struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

type upgradeRelease struct {
	version upgradeSemver
	assets  map[string]upgradeAsset
}

func fetchUpgradeRelease(ctx context.Context, pinned bool, requested upgradeSemver) (upgradeRelease, error) {
	endpoint := upgradeAPIBase + "/repos/" + upgradeRepoOwner + "/" + upgradeRepoName + "/releases/latest"
	if pinned {
		endpoint = upgradeAPIBase + "/repos/" + upgradeRepoOwner + "/" + upgradeRepoName + "/releases/tags/" + url.PathEscape(requested.Tag())
	}
	body, err := upgradeGet(ctx, endpoint, upgradeMaxReleaseJSON)
	if err != nil {
		var nf *upgradeNotFound
		if pinned && errors.As(err, &nf) {
			return upgradeRelease{}, fmt.Errorf("release %s does not exist in %s", requested.Tag(), upgradeRepoURL)
		}
		return upgradeRelease{}, fmt.Errorf("look up release: %w", err)
	}
	var doc struct {
		TagName    string         `json:"tag_name"`
		Draft      bool           `json:"draft"`
		Prerelease bool           `json:"prerelease"`
		Assets     []upgradeAsset `json:"assets"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return upgradeRelease{}, fmt.Errorf("read release description: %w", err)
	}
	if doc.Draft || doc.Prerelease {
		return upgradeRelease{}, fmt.Errorf("release %q is a draft or a prerelease; tg upgrade installs only published releases", doc.TagName)
	}
	if !strings.HasPrefix(doc.TagName, "v") {
		return upgradeRelease{}, fmt.Errorf("release tag %q is not of the form vX.Y.Z", doc.TagName)
	}
	v, ok := parseUpgradeSemver(doc.TagName)
	if !ok || v.Tag() != doc.TagName {
		return upgradeRelease{}, fmt.Errorf("release tag %q is not of the form vX.Y.Z", doc.TagName)
	}
	if pinned && v != requested {
		return upgradeRelease{}, fmt.Errorf("asked for release %s, GitHub returned %s", requested.Tag(), doc.TagName)
	}
	rel := upgradeRelease{version: v, assets: make(map[string]upgradeAsset, len(doc.Assets))}
	for _, a := range doc.Assets {
		if _, dup := rel.assets[a.Name]; dup {
			return upgradeRelease{}, fmt.Errorf("release %s lists asset %q twice", doc.TagName, a.Name)
		}
		rel.assets[a.Name] = a
	}
	return rel, nil
}

// upgradeAssetName mirrors .goreleaser.yaml archives.name_template:
// {{ .ProjectName }}_{{ .Version }}_{{ .Os }}_{{ .Arch }}, zip on Windows.
func upgradeAssetName(v upgradeSemver, goos, goarch string) (string, error) {
	switch goos + "/" + goarch {
	case "linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64":
		return fmt.Sprintf("%s_%s_%s_%s.tar.gz", upgradeProjectName, v, goos, goarch), nil
	case "windows/amd64":
		return fmt.Sprintf("%s_%s_%s_%s.zip", upgradeProjectName, v, goos, goarch), nil
	}
	return "", fmt.Errorf("no release archive is published for %s/%s; build from source instead", goos, goarch)
}

func upgradeDownloadURL(v upgradeSemver, name string) string {
	return upgradeDownloadBase + "/" + upgradeRepoOwner + "/" + upgradeRepoName + "/releases/download/" + url.PathEscape(v.Tag()) + "/" + url.PathEscape(name)
}

var checksumLine = regexp.MustCompile(`^([0-9a-f]{64})  (\S+)$`)

// checksumFor returns the lowercase hex SHA-256 that checksums.txt lists for
// name. A malformed line or a name listed twice fails the lookup.
func checksumFor(sums []byte, name string) (string, error) {
	found := ""
	for i, line := range strings.Split(strings.TrimRight(string(sums), "\n"), "\n") {
		m := checksumLine.FindStringSubmatch(line)
		if m == nil {
			return "", fmt.Errorf("%s line %d is malformed", upgradeChecksums, i+1)
		}
		if m[2] != name {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("%s lists %s twice", upgradeChecksums, name)
		}
		found = m[1]
	}
	if found == "" {
		return "", fmt.Errorf("%s does not list %s", upgradeChecksums, name)
	}
	return found, nil
}

// ── HTTP ───────────────────────────────────────────────────────────────────

type upgradeNotFound struct{ url string }

func (e *upgradeNotFound) Error() string { return "not found: " + e.url }

func upgradeCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("more than 10 redirects")
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refusing redirect to non-HTTPS URL %s", req.URL.Redacted())
	}
	return nil
}

// upgradeGet fetches rawURL over HTTPS and returns at most limit bytes; a
// longer body is an error, not a truncation.
func upgradeGet(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("refusing non-HTTPS URL %s", u.Redacted())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "tool-guard-upgrade")
	if strings.HasPrefix(rawURL, upgradeAPIBase+"/") {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	resp, err := upgradeHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", u.Redacted(), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, &upgradeNotFound{url: u.Redacted()}
	}
	if resp.StatusCode != http.StatusOK {
		hint := ""
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
			hint = " (GitHub may be rate-limiting unauthenticated requests; try again later)"
		}
		return nil, fmt.Errorf("GET %s: HTTP %d%s", u.Redacted(), resp.StatusCode, hint)
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("GET %s: response is %d bytes, more than the %d-byte limit", u.Redacted(), resp.ContentLength, limit)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", u.Redacted(), err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("GET %s: response is more than the %d-byte limit", u.Redacted(), limit)
	}
	return body, nil
}

// ── targets ────────────────────────────────────────────────────────────────

type upgradeTarget struct {
	name string // name inside the archive: tg, tg-proxy (+.exe)
	path string // absolute path of the installed file
	mode fs.FileMode
}

// upgradeTargets resolves the running tg through symlinks and adds tg-proxy
// when a file of that name is in the same directory. It also checks that the
// directory is writable, before anything is downloaded.
func upgradeTargets(goos string) ([]upgradeTarget, error) {
	exe := ""
	if goos == "windows" {
		exe = ".exe"
	}
	self, err := upgradeExecutable()
	if err != nil {
		return nil, fmt.Errorf("find the running tg: %w", err)
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil {
		return nil, fmt.Errorf("resolve the running tg: %w", err)
	}
	self, err = filepath.Abs(self)
	if err != nil {
		return nil, fmt.Errorf("resolve the running tg: %w", err)
	}
	info, err := os.Stat(self)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", self, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", self)
	}
	targets := []upgradeTarget{{name: "tg" + exe, path: self, mode: info.Mode().Perm()}}

	dir := filepath.Dir(self)
	proxy := filepath.Join(dir, "tg-proxy"+exe)
	pinfo, err := os.Lstat(proxy)
	switch {
	case err == nil && pinfo.Mode().IsRegular():
		targets = append(targets, upgradeTarget{name: "tg-proxy" + exe, path: proxy, mode: pinfo.Mode().Perm()})
	case err == nil:
		return nil, fmt.Errorf("%s is not a regular file (a symlink or another type); tg upgrade replaces only regular files. Remove it, or upgrade by hand", proxy)
	case !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("stat %s: %w", proxy, err)
	}

	probe, err := os.CreateTemp(dir, upgradeStagePrefix+"probe-*")
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil, fmt.Errorf("cannot write to %s, which holds %s: permission denied. tg upgrade never uses sudo; run it as a user who can write that directory, or install the release by hand", dir, self)
		}
		return nil, fmt.Errorf("cannot write to %s, which holds %s: %w", dir, self, err)
	}
	probe.Close()
	os.Remove(probe.Name())
	return targets, nil
}

// ── extraction ─────────────────────────────────────────────────────────────

type stagedBinary struct {
	upgradeTarget
	target    string
	staged    string
	committed bool
}

type stagedSet struct{ files []stagedBinary }

func (s stagedSet) cleanup() {
	for _, f := range s.files {
		if !f.committed && f.staged != "" {
			os.Remove(f.staged)
		}
	}
}

// stageUpgradeBinaries reads the archive, refuses it if any entry is a link,
// a special file, an absolute path or a path with "..", and writes each
// wanted binary to a temporary file next to the file it will replace.
func stageUpgradeBinaries(archive []byte, assetName string, targets []upgradeTarget) (stagedSet, error) {
	want := make(map[string]upgradeTarget, len(targets))
	for _, t := range targets {
		want[t.name] = t
	}
	contents := make(map[string][]byte, len(targets))
	take := func(name string, size int64, r io.Reader) error {
		if _, ok := want[name]; !ok {
			return nil
		}
		if _, dup := contents[name]; dup {
			return fmt.Errorf("archive %s holds %s twice", assetName, name)
		}
		if size < 0 || size > upgradeMaxBinary {
			return fmt.Errorf("archive entry %s is %d bytes, more than the %d-byte limit", name, size, upgradeMaxBinary)
		}
		b, err := io.ReadAll(io.LimitReader(r, upgradeMaxBinary+1))
		if err != nil {
			return fmt.Errorf("read %s from %s: %w", name, assetName, err)
		}
		if int64(len(b)) != size {
			return fmt.Errorf("archive entry %s is %d bytes, its header says %d", name, len(b), size)
		}
		contents[name] = b
		return nil
	}

	var err error
	if strings.HasSuffix(assetName, ".zip") {
		err = walkUpgradeZip(archive, assetName, take)
	} else {
		err = walkUpgradeTarGz(archive, assetName, take)
	}
	if err != nil {
		return stagedSet{}, err
	}

	var set stagedSet
	for _, t := range targets {
		b, ok := contents[t.name]
		if !ok {
			return set, fmt.Errorf("archive %s does not contain %s", assetName, t.name)
		}
		staged, err := writeStagedBinary(t, b)
		if err != nil {
			return set, err
		}
		set.files = append(set.files, stagedBinary{upgradeTarget: t, target: t.path, staged: staged})
	}
	return set, nil
}

func checkUpgradeEntryName(name, assetName string) error {
	if name == "" || strings.Contains(name, "\\") || strings.HasPrefix(name, "/") || filepath.IsAbs(name) || filepath.VolumeName(name) != "" {
		return fmt.Errorf("archive %s has an entry with an unsafe path %q", assetName, name)
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." {
			return fmt.Errorf("archive %s has an entry with an unsafe path %q", assetName, name)
		}
	}
	return nil
}

// upgradeEntryBase returns the name used to match a wanted binary: only a
// top-level entry ("tg", "./tg") can match.
func upgradeEntryBase(name string) (string, bool) {
	clean := path.Clean(name)
	if strings.Contains(clean, "/") {
		return "", false
	}
	return clean, true
}

func walkUpgradeTarGz(archive []byte, assetName string, take func(string, int64, io.Reader) error) error {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return fmt.Errorf("open %s: %w", assetName, err)
	}
	defer gz.Close()
	limited := &io.LimitedReader{R: gz, N: upgradeMaxUncompressed + 1}
	tr := tar.NewReader(limited)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if limited.N <= 0 {
				return fmt.Errorf("archive %s expands to more than %d bytes", assetName, upgradeMaxUncompressed)
			}
			return fmt.Errorf("read %s: %w", assetName, err)
		}
		if err := checkUpgradeEntryName(hdr.Name, assetName); err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
		case tar.TypeSymlink, tar.TypeLink:
			return fmt.Errorf("archive %s has a link entry %q; release archives hold no links", assetName, hdr.Name)
		default:
			return fmt.Errorf("archive %s has an entry %q of unsupported type %q", assetName, hdr.Name, hdr.Typeflag)
		}
		base, top := upgradeEntryBase(hdr.Name)
		if !top {
			continue
		}
		if err := take(base, hdr.Size, tr); err != nil {
			return err
		}
	}
	if limited.N <= 0 {
		return fmt.Errorf("archive %s expands to more than %d bytes", assetName, upgradeMaxUncompressed)
	}
	return nil
}

func walkUpgradeZip(archive []byte, assetName string, take func(string, int64, io.Reader) error) error {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return fmt.Errorf("open %s: %w", assetName, err)
	}
	var total uint64
	for _, f := range zr.File {
		if err := checkUpgradeEntryName(f.Name, assetName); err != nil {
			return err
		}
		mode := f.Mode()
		switch {
		case mode&fs.ModeSymlink != 0:
			return fmt.Errorf("archive %s has a link entry %q; release archives hold no links", assetName, f.Name)
		case mode.IsDir():
			continue
		case !mode.IsRegular():
			return fmt.Errorf("archive %s has an entry %q of unsupported type %s", assetName, f.Name, mode.Type())
		}
		if f.UncompressedSize64 > upgradeMaxUncompressed || total > upgradeMaxUncompressed-f.UncompressedSize64 {
			return fmt.Errorf("archive %s expands to more than %d bytes", assetName, upgradeMaxUncompressed)
		}
		total += f.UncompressedSize64
		base, top := upgradeEntryBase(f.Name)
		if !top {
			continue
		}
		if f.UncompressedSize64 > upgradeMaxBinary {
			return fmt.Errorf("archive entry %s is %d bytes, more than the %d-byte limit", f.Name, f.UncompressedSize64, upgradeMaxBinary)
		}
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("read %s from %s: %w", f.Name, assetName, err)
		}
		err = take(base, int64(f.UncompressedSize64), rc)
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// upgradeStagePrefix starts the name of every file tg upgrade creates in the
// install directory: staged binaries and the writability probe.
const upgradeStagePrefix = ".tg-upgrade-"

// upgradeStaleAge is how old a staging file must be before
// removeStaleUpgradeFiles treats it as left behind. A run stops after
// upgradeTimeout (10 minutes), so no run still going has a file this old.
const upgradeStaleAge = time.Hour

// removeStaleUpgradeFiles removes staging files that a tg upgrade killed
// before its cleanup ran left in dir, and returns their paths. It removes
// only regular files whose name starts with upgradeStagePrefix, that were
// last modified upgradeStaleAge or more before now and that the current
// user owns. It never follows or removes a symlink or a directory. A file it
// cannot remove stays, and the upgrade goes on.
func removeStaleUpgradeFiles(dir string, now time.Time) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var removed []string
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), upgradeStagePrefix) {
			continue
		}
		p := filepath.Join(dir, e.Name())
		info, err := os.Lstat(p)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if now.Sub(info.ModTime()) < upgradeStaleAge || !upgradeOwnedByCurrentUser(p, info) {
			continue
		}
		if err := os.Remove(p); err == nil {
			removed = append(removed, p)
		}
	}
	return removed
}

// writeStagedBinary writes b to a new file in the target's directory, syncs
// it and gives it the installed file's permission bits.
func writeStagedBinary(t upgradeTarget, b []byte) (string, error) {
	ext := filepath.Ext(t.name)
	f, err := os.CreateTemp(filepath.Dir(t.path), upgradeStagePrefix+"*"+ext)
	if err != nil {
		return "", fmt.Errorf("create a temporary file next to %s: %w", t.path, err)
	}
	name := f.Name()
	fail := func(err error) (string, error) {
		f.Close()
		os.Remove(name)
		return "", err
	}
	if _, err := f.Write(b); err != nil {
		return fail(fmt.Errorf("write %s: %w", name, err))
	}
	if err := f.Chmod(t.mode); err != nil {
		return fail(fmt.Errorf("chmod %s: %w", name, err))
	}
	if err := f.Sync(); err != nil {
		return fail(fmt.Errorf("sync %s: %w", name, err))
	}
	if err := f.Close(); err != nil {
		os.Remove(name)
		return "", fmt.Errorf("close %s: %w", name, err)
	}
	return name, nil
}

// ── smoke test ─────────────────────────────────────────────────────────────

// smokeTestUpgradeBinary runs the staged binary's version command and checks
// that it reports the target version: "tg 0.9.0 (commit ...)" or
// "tg-proxy 0.9.0 (commit ...)".
func smokeTestUpgradeBinary(ctx context.Context, staged, name string, target upgradeSemver) error {
	program := strings.TrimSuffix(name, ".exe")
	arg := "version"
	if program == "tg-proxy" {
		arg = "-version"
	}
	ctx, cancel := context.WithTimeout(ctx, upgradeSmokeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, staged, arg)
	cmd.Dir = filepath.Dir(staged)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the new %s did not run (%s %s): %w", program, program, arg, err)
	}
	first, _, _ := strings.Cut(out.String(), "\n")
	fields := strings.Fields(first)
	if len(fields) < 2 || fields[0] != program {
		return fmt.Errorf("the new %s printed %q for %s %s, not a version line", program, first, program, arg)
	}
	got, ok := parseUpgradeSemver(fields[1])
	if !ok || got != target {
		return fmt.Errorf("the new %s reports version %q, expected %s", program, fields[1], target)
	}
	return nil
}
