package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/theupdateframework/go-tuf/v2/metadata/fetcher"
)

const upgradeSLSAProvenanceV1 = "https://slsa.dev/provenance/v1"

// upgradeTrustedMaterial returns the Sigstore trust roots. The default is the
// public-good root from Sigstore's TUF repository, bootstrapped from the TUF
// root embedded in sigstore-go. Tests replace it with a fixed snapshot. It
// writes notices, such as running without a TUF cache, to stderr.
var upgradeTrustedMaterial = sigstorePublicGoodTrustedMaterial

// upgradeRequireSCT requires a certificate-transparency timestamp in the
// Fulcio certificate, as every public-good certificate carries one. Only
// tests that sign with sigstore-go's in-memory CA, which embeds none, turn
// it off.
var upgradeRequireSCT = true

// sigstorePublicGoodTrustedMaterial updates the Sigstore public-good trusted
// root through TUF. Trust is anchored on the TUF root embedded in
// sigstore-go whether or not a local cache is used; the cache only saves
// downloads. When the cache directory cannot be used, or the update with it
// fails, the update runs again with the cache turned off, in memory.
func sigstorePublicGoodTrustedMaterial(_ context.Context, stderr io.Writer) (root.TrustedMaterial, error) {
	cacheDir, cacheErr := upgradeTUFCacheDir(os.UserCacheDir())
	if cacheErr == nil {
		tr, err := upgradeFetchTrustedRoot(cacheDir)
		if err == nil {
			return tr, nil
		}
		cacheErr = fmt.Errorf("the update with the cache at %s failed: %w", cacheDir, err)
	}
	fmt.Fprintf(stderr, "upgrade: not using a Sigstore TUF cache (%v); fetching the trusted root without one\n", cacheErr)
	return upgradeFetchTrustedRoot("")
}

// upgradeFetchTrustedRoot is sigstoreTrustedRootViaTUF. Tests replace it to
// see which cache directory sigstorePublicGoodTrustedMaterial chose without
// going to the network.
var upgradeFetchTrustedRoot = sigstoreTrustedRootViaTUF

// upgradeTUFOptions returns the TUF client options: the public-good mirror,
// the TUF root embedded in sigstore-go, and cacheDir as the cache, or no
// local cache at all when cacheDir is "".
func upgradeTUFOptions(cacheDir string) *tuf.Options {
	opts := tuf.DefaultOptions()
	opts.RepositoryBaseURL = tuf.DefaultMirror
	opts.Root = tuf.DefaultRoot()
	opts.CachePath = cacheDir
	opts.DisableLocalCache = cacheDir == ""
	return opts
}

// upgradeTUFCacheDir returns <user cache dir>/tool-guard/sigstore-tuf,
// creating the user cache directory and each of the two directories under it
// with mode 0700 when it is missing.
// It refuses the directory, with an error that says why, when the user cache
// directory is unknown, when tool-guard or sigstore-tuf is a symlink or not
// a directory, or when sigstore-tuf cannot be written to. A symlink is
// refused rather than followed so that the cache cannot be redirected to
// another place; the user cache directory itself may be a symlink.
func upgradeTUFCacheDir(base string, baseErr error) (string, error) {
	if baseErr != nil {
		return "", fmt.Errorf("no user cache directory: %w", baseErr)
	}
	if base == "" {
		return "", errors.New("no user cache directory")
	}
	// The user cache directory (~/.cache) may not exist yet on a new
	// account. It is the user's own directory and may be a symlink.
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	dir := base
	for _, name := range []string{"tool-guard", "sigstore-tuf"} {
		dir = filepath.Join(dir, name)
		info, err := os.Lstat(dir)
		if errors.Is(err, fs.ErrNotExist) {
			// Mkdir, not MkdirAll: it fails if something appeared at dir
			// after the Lstat, and the Lstat below checks what is there.
			if err := os.Mkdir(dir, 0o700); err != nil {
				return "", err
			}
			info, err = os.Lstat(dir)
		}
		if err != nil {
			return "", fmt.Errorf("stat %s: %w", dir, err)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return "", fmt.Errorf("%s is a symlink", dir)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("%s is not a directory", dir)
		}
	}
	probe, err := os.CreateTemp(dir, ".probe-*")
	if err != nil {
		return "", fmt.Errorf("%s is not writable: %w", dir, err)
	}
	name := probe.Name()
	probe.Close()
	if err := os.Remove(name); err != nil {
		return "", fmt.Errorf("%s is not usable: %w", dir, err)
	}
	return dir, nil
}

// sigstoreTrustedRootViaTUF fetches the trusted root through TUF, caching
// TUF metadata in cacheDir, or only in memory when cacheDir is "".
func sigstoreTrustedRootViaTUF(cacheDir string) (root.TrustedMaterial, error) {
	opts := upgradeTUFOptions(cacheDir)
	f := fetcher.NewDefaultFetcher()
	f.SetHTTPUserAgent("tool-guard-upgrade")
	f.SetHTTPClient(&http.Client{Timeout: 60 * time.Second, CheckRedirect: upgradeCheckRedirect})
	opts.Fetcher = f
	client, err := tuf.New(opts)
	if err != nil {
		return nil, fmt.Errorf("update the Sigstore trusted root from %s: %w", tuf.DefaultMirror, err)
	}
	tr, err := root.GetTrustedRoot(client)
	if err != nil {
		return nil, fmt.Errorf("read the Sigstore trusted root: %w", err)
	}
	return tr, nil
}

// upgradeExpectedSAN is the certificate identity GitHub Actions gives the
// release workflow when it runs for tag.
func upgradeExpectedSAN(tag string) string {
	return upgradeRepoURL + "/" + upgradeWorkflowPath + "@refs/tags/" + tag
}

// upgradeExpectedExtensions are the Fulcio certificate extensions, copied by
// Fulcio from GitHub's OIDC token, that the release workflow's certificate
// for tag must carry. The numeric repository and owner IDs do not move with
// a name: a repository or organization created under the same name after a
// rename or deletion gets new IDs. RunInvocationURI holds a run number, so
// checkUpgradeResult checks its prefix (upgradeRunURIPrefix) instead.
func upgradeExpectedExtensions(tag string) certificate.Extensions {
	return certificate.Extensions{
		SourceRepositoryIdentifier:      upgradeRepoID,
		SourceRepositoryOwnerIdentifier: upgradeRepoOwnerID,
		SourceRepositoryURI:             upgradeRepoURL,
		SourceRepositoryRef:             "refs/tags/" + tag,
		BuildTrigger:                    "push",
		RunnerEnvironment:               "github-hosted",
		BuildSignerURI:                  upgradeExpectedSAN(tag),
	}
}

// upgradeRunURIPrefix starts every RunInvocationURI of a workflow run in
// this repository: <repository>/actions/runs/<run id>/attempts/<n>.
const upgradeRunURIPrefix = upgradeRepoURL + "/actions/runs/"

type upgradeProvenance struct {
	san    string
	issuer string
	// timestamp is the verified time the signature was observed, and
	// timestampSource says who vouches for it: "transparency log" (the
	// signed entry timestamp of a Rekor v1 entry) or "timestamp authority
	// <URI>" (an RFC 3161 timestamp, as Rekor v2 bundles carry).
	timestamp       time.Time
	timestampSource string
}

// verifyUpgradeProvenance fetches the attestations GitHub stores for the
// archive digest and returns the first one that passes every check in
// verifyUpgradeBundle. If none passes, the error lists why each failed.
func verifyUpgradeProvenance(ctx context.Context, digest []byte, assetName string, target upgradeSemver, stderr io.Writer) (upgradeProvenance, error) {
	hexDigest := hex.EncodeToString(digest)
	endpoint := upgradeAPIBase + "/repos/" + upgradeRepoOwner + "/" + upgradeRepoName + "/attestations/sha256:" + hexDigest
	body, err := upgradeGet(ctx, endpoint, upgradeMaxAttestationsJSON)
	if err != nil {
		var nf *upgradeNotFound
		if errors.As(err, &nf) {
			return upgradeProvenance{}, fmt.Errorf("%s has no attestation for sha256:%s", upgradeRepoURL, hexDigest)
		}
		return upgradeProvenance{}, fmt.Errorf("fetch attestations: %w", err)
	}
	var doc struct {
		Attestations []struct {
			Bundle json.RawMessage `json:"bundle"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return upgradeProvenance{}, fmt.Errorf("read attestations: %w", err)
	}
	if len(doc.Attestations) == 0 {
		return upgradeProvenance{}, fmt.Errorf("%s has no attestation for sha256:%s", upgradeRepoURL, hexDigest)
	}
	tm, err := upgradeTrustedMaterial(ctx, stderr)
	if err != nil {
		return upgradeProvenance{}, err
	}
	var reasons []string
	for i, a := range doc.Attestations {
		prov, err := verifyUpgradeBundle(a.Bundle, tm, digest, assetName, target.Tag())
		if err == nil {
			return prov, nil
		}
		reasons = append(reasons, fmt.Sprintf("attestation %d: %v", i+1, err))
	}
	return upgradeProvenance{}, errors.New(strings.Join(reasons, "; "))
}

// verifyUpgradeBundle verifies one Sigstore bundle with sigstore-go and then
// checks what the release must say about itself.
//
// sigstore-go checks: the bundle's transparency-log entry verifies (an
// inclusion proof, and the signed entry timestamp when there is one); at
// least one observer timestamp verifies, either that signed entry timestamp
// (Rekor v1) or an RFC 3161 timestamp from a trusted timestamp authority
// (Rekor v2 entries have no signed entry timestamp); the Fulcio certificate
// chains to the trusted root at every verified timestamp; the certificate
// carries an SCT; the DSSE signature verifies with the certificate's key; the
// statement's subjects include the archive digest; the certificate's SAN,
// OIDC issuer and the extensions in upgradeExpectedExtensions equal the
// expected values exactly.
//
// checkUpgradeResult then checks the same identity again from the
// certificate summary, the run URI prefix, that a timestamp was verified,
// that the statement is SLSA provenance v1, that the subject with the archive
// digest carries the archive's name, and that the provenance names this
// repository's release workflow at tag.
func verifyUpgradeBundle(raw []byte, tm root.TrustedMaterial, digest []byte, assetName, tag string) (upgradeProvenance, error) {
	var b bundle.Bundle
	if err := b.UnmarshalJSON(raw); err != nil {
		return upgradeProvenance{}, fmt.Errorf("parse Sigstore bundle: %w", err)
	}
	result, err := upgradeSigstoreVerify(&b, tm, digest, tag)
	if err != nil {
		return upgradeProvenance{}, err
	}
	return checkUpgradeResult(result, digest, assetName, tag)
}

// upgradeSigstoreVerify runs sigstore-go's verifier with the policy described
// at verifyUpgradeBundle.
func upgradeSigstoreVerify(entity verify.SignedEntity, tm root.TrustedMaterial, digest []byte, tag string) (*verify.VerificationResult, error) {
	opts := []verify.VerifierOption{
		// One verified log entry: an inclusion proof, Rekor v1 or v2.
		verify.WithTransparencyLog(1),
		// One verified time: a Rekor v1 signed entry timestamp or an RFC
		// 3161 timestamp. WithIntegratedTimestamps would accept only the
		// first and so reject every Rekor v2 bundle.
		verify.WithObserverTimestamps(1),
	}
	if upgradeRequireSCT {
		opts = append(opts, verify.WithSignedCertificateTimestamps(1))
	}
	verifier, err := verify.NewVerifier(tm, opts...)
	if err != nil {
		return nil, fmt.Errorf("configure the Sigstore verifier: %w", err)
	}
	sanMatcher, err := verify.NewSANMatcher(upgradeExpectedSAN(tag), "")
	if err != nil {
		return nil, fmt.Errorf("configure the expected identity: %w", err)
	}
	issuerMatcher, err := verify.NewIssuerMatcher(upgradeOIDCIssuer, "")
	if err != nil {
		return nil, fmt.Errorf("configure the expected identity: %w", err)
	}
	identity, err := verify.NewCertificateIdentity(sanMatcher, issuerMatcher, upgradeExpectedExtensions(tag))
	if err != nil {
		return nil, fmt.Errorf("configure the expected identity: %w", err)
	}
	return verifier.Verify(entity, verify.NewPolicy(
		verify.WithArtifactDigest("sha256", digest),
		verify.WithCertificateIdentity(identity),
	))
}

// checkUpgradeResult checks a verification result that sigstore-go has
// already accepted. Every check here repeats or extends a sigstore-go check,
// so a change in sigstore-go's defaults cannot silently drop one.
func checkUpgradeResult(result *verify.VerificationResult, digest []byte, assetName, tag string) (upgradeProvenance, error) {
	if result == nil || result.Signature == nil || result.Signature.Certificate == nil {
		return upgradeProvenance{}, errors.New("the bundle was not signed with a certificate")
	}
	cert := result.Signature.Certificate
	wantSAN := upgradeExpectedSAN(tag)
	if cert.SubjectAlternativeName != wantSAN {
		return upgradeProvenance{}, fmt.Errorf("certificate identity is %q, expected %q", cert.SubjectAlternativeName, wantSAN)
	}
	if cert.Extensions.Issuer != upgradeOIDCIssuer {
		return upgradeProvenance{}, fmt.Errorf("certificate OIDC issuer is %q, expected %q", cert.Extensions.Issuer, upgradeOIDCIssuer)
	}
	got, want := cert.Extensions, upgradeExpectedExtensions(tag)
	for _, f := range []struct{ name, got, want string }{
		{"source repository ID", got.SourceRepositoryIdentifier, want.SourceRepositoryIdentifier},
		{"source repository owner ID", got.SourceRepositoryOwnerIdentifier, want.SourceRepositoryOwnerIdentifier},
		{"source repository URI", got.SourceRepositoryURI, want.SourceRepositoryURI},
		{"source repository ref", got.SourceRepositoryRef, want.SourceRepositoryRef},
		{"build trigger", got.BuildTrigger, want.BuildTrigger},
		{"runner environment", got.RunnerEnvironment, want.RunnerEnvironment},
		{"build signer URI", got.BuildSignerURI, want.BuildSignerURI},
	} {
		if f.want == "" || f.got != f.want {
			return upgradeProvenance{}, fmt.Errorf("certificate %s is %q, expected %q", f.name, f.got, f.want)
		}
	}
	if !strings.HasPrefix(got.RunInvocationURI, upgradeRunURIPrefix) {
		return upgradeProvenance{}, fmt.Errorf("certificate run invocation URI is %q, expected a run under %q", got.RunInvocationURI, upgradeRunURIPrefix)
	}

	var ts verify.TimestampVerificationResult
	for _, want := range []string{"Tlog", "TimestampAuthority"} {
		for _, v := range result.VerifiedTimestamps {
			if v.Type == want && !v.Timestamp.IsZero() {
				ts = v
				break
			}
		}
		if ts.Type != "" {
			break
		}
	}
	source := ""
	switch ts.Type {
	case "Tlog":
		source = "transparency log"
	case "TimestampAuthority":
		source = strings.TrimSpace("timestamp authority " + ts.URI)
	default:
		return upgradeProvenance{}, errors.New("no transparency-log or timestamp-authority timestamp was verified")
	}

	st := result.Statement
	if st == nil {
		return upgradeProvenance{}, errors.New("the bundle holds no in-toto statement")
	}
	if st.GetPredicateType() != upgradeSLSAProvenanceV1 {
		return upgradeProvenance{}, fmt.Errorf("statement predicate type is %q, expected %q", st.GetPredicateType(), upgradeSLSAProvenanceV1)
	}
	hexDigest := hex.EncodeToString(digest)
	named := false
	for _, s := range st.GetSubject() {
		if s.GetDigest()["sha256"] != hexDigest {
			continue
		}
		if s.GetName() != assetName {
			return upgradeProvenance{}, fmt.Errorf("statement names sha256:%s %q, expected %q", hexDigest, s.GetName(), assetName)
		}
		named = true
	}
	if !named {
		return upgradeProvenance{}, fmt.Errorf("statement has no subject with sha256:%s", hexDigest)
	}

	pred := st.GetPredicate().AsMap()
	workflow := nestedUpgradeMap(pred, "buildDefinition", "externalParameters", "workflow")
	wantWorkflow := map[string]string{
		"repository": upgradeRepoURL,
		"path":       upgradeWorkflowPath,
		"ref":        "refs/tags/" + tag,
	}
	for _, key := range []string{"repository", "path", "ref"} {
		got, _ := workflow[key].(string)
		if got != wantWorkflow[key] {
			return upgradeProvenance{}, fmt.Errorf("provenance workflow %s is %q, expected %q", key, got, wantWorkflow[key])
		}
	}
	return upgradeProvenance{san: cert.SubjectAlternativeName, issuer: cert.Extensions.Issuer, timestamp: ts.Timestamp, timestampSource: source}, nil
}

func nestedUpgradeMap(m map[string]any, keys ...string) map[string]any {
	for _, k := range keys {
		next, _ := m[k].(map[string]any)
		if next == nil {
			return nil
		}
		m = next
	}
	return m
}
