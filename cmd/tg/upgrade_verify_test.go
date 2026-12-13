package main

// Tests for the Sigstore step of tg upgrade.
//
// Real fixtures (testdata/upgrade): the attestation GitHub stores for the
// v0.8.1 and v0.8.0 linux/amd64 archives (bundle_url removed), and the
// Sigstore public-good trusted_root.json fetched through TUF on 2026-12-10.
// Verification uses the transparency log's signed time, not the clock, so
// these tests do not expire.
//
// Crafted identities (another issuer, repository, workflow, tag or
// certificate extension) and crafted log shapes (Rekor v1 or v2, with or
// without an RFC 3161 timestamp) are signed by testSigstore: sigstore-go's
// in-memory Sigstore (pkg/testing/ca) plus a Fulcio CA and a Rekor v2 log key
// held here. Its certificates carry no SCT; those tests turn off
// upgradeRequireSCT and nothing else.

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	rekortilespb "github.com/sigstore/rekor-tiles/v2/pkg/generated/protobuf"
	rekornote "github.com/sigstore/rekor-tiles/v2/pkg/note"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/tlog"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
	"golang.org/x/mod/sumdb/note"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const (
	v081LinuxAmd64      = "tool-guard-core_0.8.1_linux_amd64.tar.gz"
	v081LinuxAmd64SHA   = "4fc30eaf478e63d24157d225da9317dec9acea7b08400d56db976b79dbf64870"
	v081DarwinAmd64     = "tool-guard-core_0.8.1_darwin_amd64.tar.gz"
	v080LinuxAmd64      = "tool-guard-core_0.8.0_linux_amd64.tar.gz"
	v080LinuxAmd64SHA   = "76f1c9541fdf37f51c2018cea4ec68c7995aaf26ae7ff2d0aaa75ddba48a7952"
	v081IntegratedEpoch = 1792257826
)

func fixtureTrustedRoot(t *testing.T) *root.TrustedRoot {
	t.Helper()
	tr, err := root.NewTrustedRootFromPath(filepath.Join("testdata", "upgrade", "trusted_root.json"))
	if err != nil {
		t.Fatalf("load trusted root fixture: %v", err)
	}
	return tr
}

// fixtureBundle returns the first bundle of a saved attestations response.
func fixtureBundle(t *testing.T, name string) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", "upgrade", name))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Attestations []struct {
			Bundle json.RawMessage `json:"bundle"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Attestations) != 1 {
		t.Fatalf("%s holds %d attestations, want 1", name, len(doc.Attestations))
	}
	return doc.Attestations[0].Bundle
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestUpgradeVerifiesGenuineV081Bundle(t *testing.T) {
	if !upgradeRequireSCT {
		t.Fatal("upgradeRequireSCT must default to true")
	}
	prov, err := verifyUpgradeBundle(fixtureBundle(t, "attestations-v0.8.1-linux_amd64.json"),
		fixtureTrustedRoot(t), mustHex(t, v081LinuxAmd64SHA), v081LinuxAmd64, "v0.8.1")
	if err != nil {
		t.Fatalf("genuine v0.8.1 bundle rejected: %v", err)
	}
	wantSAN := "https://github.com/dimaggi-ai/tool-guard-core/.github/workflows/release.yml@refs/tags/v0.8.1"
	if prov.san != wantSAN {
		t.Errorf("san = %q, want %q", prov.san, wantSAN)
	}
	if prov.issuer != "https://token.actions.githubusercontent.com" {
		t.Errorf("issuer = %q", prov.issuer)
	}
	if !prov.timestamp.Equal(time.Unix(v081IntegratedEpoch, 0)) || prov.timestampSource != "transparency log" {
		t.Errorf("timestamp = %s from %q, want %s from the transparency log", prov.timestamp, prov.timestampSource, time.Unix(v081IntegratedEpoch, 0))
	}
}

func TestUpgradeChecksumsFixtureMatchesBundleSubject(t *testing.T) {
	sums, err := os.ReadFile(filepath.Join("testdata", "upgrade", "checksums-v0.8.1.txt"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := checksumFor(sums, v081LinuxAmd64)
	if err != nil || got != v081LinuxAmd64SHA {
		t.Fatalf("checksumFor = %q, %v; want %s", got, err, v081LinuxAmd64SHA)
	}
}

func TestUpgradeRejectsGenuineBundleForADifferentDigest(t *testing.T) {
	other := sha256.Sum256([]byte("an archive that was changed after release"))
	_, err := verifyUpgradeBundle(fixtureBundle(t, "attestations-v0.8.1-linux_amd64.json"),
		fixtureTrustedRoot(t), other[:], v081LinuxAmd64, "v0.8.1")
	if err == nil {
		t.Fatal("bundle accepted for a digest it does not name")
	}
	if !strings.Contains(err.Error(), "digest") {
		t.Errorf("error does not mention the digest: %v", err)
	}
}

func TestUpgradeRejectsGenuineDigestUnderAnotherAssetName(t *testing.T) {
	// The v0.8.1 statement lists every archive. The linux digest presented as
	// the darwin archive must fail: the name is part of what was signed.
	_, err := verifyUpgradeBundle(fixtureBundle(t, "attestations-v0.8.1-linux_amd64.json"),
		fixtureTrustedRoot(t), mustHex(t, v081LinuxAmd64SHA), v081DarwinAmd64, "v0.8.1")
	if err == nil || !strings.Contains(err.Error(), "statement names") {
		t.Fatalf("err = %v, want a subject-name mismatch", err)
	}
}

func TestUpgradeRejectsReplayedOlderReleaseBundle(t *testing.T) {
	// v0.8.0 is genuine for v0.8.0 ...
	bundleJSON := fixtureBundle(t, "attestations-v0.8.0-linux_amd64.json")
	if _, err := verifyUpgradeBundle(bundleJSON, fixtureTrustedRoot(t), mustHex(t, v080LinuxAmd64SHA), v080LinuxAmd64, "v0.8.0"); err != nil {
		t.Fatalf("genuine v0.8.0 bundle rejected for v0.8.0: %v", err)
	}
	// ... and must not pass as v0.8.1: its certificate names refs/tags/v0.8.0.
	_, err := verifyUpgradeBundle(bundleJSON, fixtureTrustedRoot(t), mustHex(t, v080LinuxAmd64SHA), v080LinuxAmd64, "v0.8.1")
	if err == nil {
		t.Fatal("v0.8.0 bundle accepted for tag v0.8.1")
	}
	if !strings.Contains(err.Error(), `expected SAN value "https://github.com/dimaggi-ai/tool-guard-core/.github/workflows/release.yml@refs/tags/v0.8.1"`) {
		t.Errorf("error does not name the expected SAN: %v", err)
	}
}

func TestUpgradeRejectsTamperedGenuineBundle(t *testing.T) {
	var b map[string]any
	if err := json.Unmarshal(fixtureBundle(t, "attestations-v0.8.1-linux_amd64.json"), &b); err != nil {
		t.Fatal(err)
	}
	env := b["dsseEnvelope"].(map[string]any)
	payload, err := base64.StdEncoding.DecodeString(env["payload"].(string))
	if err != nil {
		t.Fatal(err)
	}
	// Point the linux subject at another digest and keep the signature.
	other := sha256.Sum256([]byte("swapped"))
	payload = []byte(strings.Replace(string(payload), v081LinuxAmd64SHA, hex.EncodeToString(other[:]), 1))
	env["payload"] = base64.StdEncoding.EncodeToString(payload)
	tampered, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyUpgradeBundle(tampered, fixtureTrustedRoot(t), other[:], v081LinuxAmd64, "v0.8.1"); err == nil {
		t.Fatal("bundle with an edited statement was accepted")
	}
}

func TestUpgradeRejectsBundleAgainstAnotherTrustRoot(t *testing.T) {
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyUpgradeBundle(fixtureBundle(t, "attestations-v0.8.1-linux_amd64.json"),
		vs, mustHex(t, v081LinuxAmd64SHA), v081LinuxAmd64, "v0.8.1"); err == nil {
		t.Fatal("public-good bundle accepted against an unrelated trust root")
	}
}

// ── crafted identities ─────────────────────────────────────────────────────

type provSubject struct{ name, sha string }

type provSpec struct {
	predicateType string
	repository    string
	path          string
	ref           string
	subjects      []provSubject
}

func goodProvSpec(tag string, subjects ...provSubject) provSpec {
	return provSpec{
		predicateType: upgradeSLSAProvenanceV1,
		repository:    upgradeRepoURL,
		path:          upgradeWorkflowPath,
		ref:           "refs/tags/" + tag,
		subjects:      subjects,
	}
}

func (p provSpec) statement(t *testing.T) []byte {
	t.Helper()
	var subjects []map[string]any
	for _, s := range p.subjects {
		subjects = append(subjects, map[string]any{"name": s.name, "digest": map[string]string{"sha256": s.sha}})
	}
	st := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       subjects,
		"predicateType": p.predicateType,
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType": "https://actions.github.io/buildtypes/workflow/v1",
				"externalParameters": map[string]any{
					"workflow": map[string]any{"repository": p.repository, "path": p.path, "ref": p.ref},
				},
			},
			"runDetails": map[string]any{"builder": map[string]any{"id": "https://github.com/actions/runner/github-hosted"}},
		},
	}
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// certSpec is what a crafted Fulcio certificate says: its URI SAN, its OIDC
// issuer and the GitHub Actions extensions Fulcio copies from the OIDC token.
type certSpec struct {
	san    string
	issuer string
	ext    certificate.Extensions // ext.Issuer is ignored; issuer is used
}

// goodCertSpec mirrors the certificate GitHub Actions gets for release.yml
// at tag (compare TestUpgradeFixtureCertificatesCarryPinnedExtensions).
func goodCertSpec(tag string) certSpec {
	return certSpec{
		san:    upgradeExpectedSAN(tag),
		issuer: upgradeOIDCIssuer,
		ext: certificate.Extensions{
			BuildSignerURI:                      upgradeExpectedSAN(tag),
			BuildSignerDigest:                   strings.Repeat("c", 40),
			RunnerEnvironment:                   "github-hosted",
			SourceRepositoryURI:                 "https://github.com/dimaggi-ai/tool-guard-core",
			SourceRepositoryDigest:              strings.Repeat("c", 40),
			SourceRepositoryRef:                 "refs/tags/" + tag,
			SourceRepositoryIdentifier:          "1264439507",
			SourceRepositoryOwnerURI:            "https://github.com/dimaggi-ai",
			SourceRepositoryOwnerIdentifier:     "317975924",
			BuildConfigURI:                      upgradeExpectedSAN(tag),
			BuildConfigDigest:                   strings.Repeat("c", 40),
			BuildTrigger:                        "push",
			RunInvocationURI:                    "https://github.com/dimaggi-ai/tool-guard-core/actions/runs/39053057940/attempts/1",
			SourceRepositoryVisibilityAtSigning: "public",
		},
	}
}

// tlogShape is how a crafted bundle proves its log entry and its time.
type tlogShape int

const (
	// Rekor v1 entry with an inclusion promise (signed entry timestamp) and
	// an inclusion proof, no RFC 3161 timestamp: what GitHub serves today.
	shapeRekorV1Promise tlogShape = iota
	// Rekor v1 entry with only an inclusion proof, plus an RFC 3161
	// timestamp: the genuine bundle with its promise removed, timestamped.
	shapeRekorV1ProofTSA
	// Rekor v1 entry with only an inclusion proof and no RFC 3161
	// timestamp: nothing in the bundle vouches for a time.
	shapeRekorV1ProofOnly
	// Rekor v2 (hashedrekord v0.0.2 over the DSSE PAE, inclusion proof with
	// a signed-note checkpoint, no integrated time) plus an RFC 3161
	// timestamp: what a Rekor v2 attestation looks like.
	shapeRekorV2TSA
	// Rekor v2 entry without an RFC 3161 timestamp.
	shapeRekorV2Only
)

const testRekorV2URL = "https://rekor-v2.localhost"

// testSigstore is sigstore-go's in-memory Sigstore with two additions: a
// Fulcio CA whose key this file holds, so a test can set every certificate
// extension, and a second Rekor log key that signs Rekor v2 checkpoints. The
// Rekor v1 log, the TSA and the CT log are the VirtualSigstore's own.
type testSigstore struct {
	*ca.VirtualSigstore
	fulcio     *root.FulcioCertificateAuthority
	fulcioKey  *ecdsa.PrivateKey
	rekorV2Key *ecdsa.PrivateKey
	rekorV2ID  []byte
}

func (s *testSigstore) FulcioCertificateAuthorities() []root.CertificateAuthority {
	return []root.CertificateAuthority{s.fulcio}
}

func (s *testSigstore) RekorLogs() map[string]*root.TransparencyLog {
	logs := s.VirtualSigstore.RekorLogs()
	logs[hex.EncodeToString(s.rekorV2ID)] = &root.TransparencyLog{
		BaseURL:             testRekorV2URL,
		ID:                  s.rekorV2ID,
		ValidityPeriodStart: time.Now().Add(-time.Hour),
		ValidityPeriodEnd:   time.Now().Add(time.Hour),
		HashFunc:            crypto.SHA256,
		PublicKey:           s.rekorV2Key.Public(),
		SignatureHashFunc:   crypto.SHA256,
	}
	return logs
}

func newTestSigstore(t *testing.T) *testSigstore {
	t.Helper()
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	rootCert, rootKey, err := ca.GenerateRootCa()
	if err != nil {
		t.Fatal(err)
	}
	interCert, interKey, err := ca.GenerateFulcioIntermediate(rootCert, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	v2Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkix, err := x509.MarshalPKIXPublicKey(v2Key.Public())
	if err != nil {
		t.Fatal(err)
	}
	v2ID := sha256.Sum256(pkix)
	return &testSigstore{
		VirtualSigstore: vs,
		fulcio: &root.FulcioCertificateAuthority{
			Root:                rootCert,
			Intermediates:       []*x509.Certificate{interCert},
			ValidityPeriodStart: time.Now().Add(-5 * time.Hour),
			ValidityPeriodEnd:   time.Now().Add(time.Hour),
			URI:                 "https://fulcio.localhost",
		},
		fulcioKey:  interKey,
		rekorV2Key: v2Key,
		rekorV2ID:  v2ID[:],
	}
}

// leaf issues a 10-minute Fulcio certificate for cs, as Fulcio does: URI
// SAN, issuer in OID .1.8 and each non-empty extension as a DER UTF8String.
func (s *testSigstore) leaf(t *testing.T, cs certSpec) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	san, err := url.Parse(cs.san)
	if err != nil {
		t.Fatal(err)
	}
	var exts []pkix.Extension
	add := func(oid asn1.ObjectIdentifier, v string) {
		if v == "" {
			return
		}
		der, err := asn1.MarshalWithParams(v, "utf8")
		if err != nil {
			t.Fatal(err)
		}
		exts = append(exts, pkix.Extension{Id: oid, Value: der})
	}
	e := cs.ext
	add(certificate.OIDIssuerV2, cs.issuer)
	add(certificate.OIDBuildSignerURI, e.BuildSignerURI)
	add(certificate.OIDBuildSignerDigest, e.BuildSignerDigest)
	add(certificate.OIDRunnerEnvironment, e.RunnerEnvironment)
	add(certificate.OIDSourceRepositoryURI, e.SourceRepositoryURI)
	add(certificate.OIDSourceRepositoryDigest, e.SourceRepositoryDigest)
	add(certificate.OIDSourceRepositoryRef, e.SourceRepositoryRef)
	add(certificate.OIDSourceRepositoryIdentifier, e.SourceRepositoryIdentifier)
	add(certificate.OIDSourceRepositoryOwnerURI, e.SourceRepositoryOwnerURI)
	add(certificate.OIDSourceRepositoryOwnerIdentifier, e.SourceRepositoryOwnerIdentifier)
	add(certificate.OIDBuildConfigURI, e.BuildConfigURI)
	add(certificate.OIDBuildConfigDigest, e.BuildConfigDigest)
	add(certificate.OIDBuildTrigger, e.BuildTrigger)
	add(certificate.OIDRunInvocationURI, e.RunInvocationURI)
	add(certificate.OIDSourceRepositoryVisibilityAtSigning, e.SourceRepositoryVisibilityAtSigning)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:    serial,
		URIs:            []*url.URL{san},
		NotBefore:       now.Add(-time.Second),
		NotAfter:        now.Add(10 * time.Minute),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		ExtraExtensions: exts,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.fulcio.Intermediates[0], &key.PublicKey, s.fulcioKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// rekorV2Entry logs a DSSE envelope the way Rekor v2 does: a hashedrekord
// v0.0.2 entry over the envelope's PAE, in a one-leaf tree whose checkpoint
// the v2 log key signs, with no integrated time.
func (s *testSigstore) rekorV2Entry(t *testing.T, leaf *x509.Certificate, pae, sig []byte) *protorekor.TransparencyLogEntry {
	t.Helper()
	digest := sha256.Sum256(pae)
	entry := &rekortilespb.Entry{
		ApiVersion: "0.0.2",
		Kind:       "hashedrekord",
		Spec: &rekortilespb.Spec{Spec: &rekortilespb.Spec_HashedRekordV002{HashedRekordV002: &rekortilespb.HashedRekordLogEntryV002{
			Data: &protocommon.HashOutput{Algorithm: protocommon.HashAlgorithm_SHA2_256, Digest: digest[:]},
			Signature: &rekortilespb.Signature{
				Content: sig,
				Verifier: &rekortilespb.Verifier{
					KeyDetails: protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256,
					Verifier:   &rekortilespb.Verifier_X509Certificate{X509Certificate: &protocommon.X509Certificate{RawBytes: leaf.Raw}},
				},
			},
		}}},
	}
	serialized, err := protojson.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	body, err := jsoncanonicalizer.Transform(serialized)
	if err != nil {
		t.Fatal(err)
	}
	leafHash := sha256.Sum256(append([]byte{0}, body...))
	u, err := url.Parse(testRekorV2URL)
	if err != nil {
		t.Fatal(err)
	}
	origin := u.Hostname()
	sv, err := signature.LoadECDSASignerVerifier(s.rekorV2Key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := rekornote.NewNoteSigner(context.Background(), origin, sv)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := fmt.Sprintf("%s\n%d\n%s\n", origin, 1, base64.StdEncoding.EncodeToString(leafHash[:]))
	signed, err := note.Sign(&note.Note{Text: checkpoint}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return &protorekor.TransparencyLogEntry{
		LogIndex:    0,
		LogId:       &protocommon.LogId{KeyId: s.rekorV2ID},
		KindVersion: &protorekor.KindVersion{Kind: "hashedrekord", Version: "0.0.2"},
		InclusionProof: &protorekor.InclusionProof{
			LogIndex:   0,
			TreeSize:   1,
			RootHash:   leafHash[:],
			Hashes:     [][]byte{},
			Checkpoint: &protorekor.Checkpoint{Envelope: string(signed)},
		},
		CanonicalizedBody: body,
	}
}

// bundleJSON signs statement under a certificate for cs, logs it in the
// given shape and serialises it as a v0.3 bundle, the format GitHub serves.
func (s *testSigstore) bundleJSON(t *testing.T, cs certSpec, statement []byte, shape tlogShape) []byte {
	t.Helper()
	leaf, key := s.leaf(t, cs)
	const payloadType = "application/vnd.in-toto+json"
	pae := dsse.PAE(payloadType, statement)
	h := sha256.Sum256(pae)
	sig, err := ecdsa.SignASN1(rand.Reader, key, h[:])
	if err != nil {
		t.Fatal(err)
	}

	var tle *protorekor.TransparencyLogEntry
	switch shape {
	case shapeRekorV1Promise, shapeRekorV1ProofTSA, shapeRekorV1ProofOnly:
		env := &dsse.Envelope{
			PayloadType: payloadType,
			Payload:     base64.StdEncoding.EncodeToString(statement),
			Signatures:  []dsse.Signature{{Sig: base64.StdEncoding.EncodeToString(sig)}},
		}
		entry, err := s.GenerateTlogEntry(leaf, env, sig, time.Now().Add(5*time.Minute).Unix(), true)
		if err != nil {
			t.Fatal(err)
		}
		tle = proto.Clone(entry.TransparencyLogEntry()).(*protorekor.TransparencyLogEntry)
		tle.KindVersion = &protorekor.KindVersion{Kind: "dsse", Version: "0.0.1"}
		tle.InclusionPromise = nil
		if shape == shapeRekorV1Promise {
			set, err := s.RekorSignPayload(tlog.RekorPayload{
				Body:           base64.StdEncoding.EncodeToString(tle.CanonicalizedBody),
				IntegratedTime: tle.IntegratedTime,
				LogIndex:       tle.LogIndex,
				LogID:          hex.EncodeToString(tle.LogId.KeyId),
			})
			if err != nil {
				t.Fatal(err)
			}
			tle.InclusionPromise = &protorekor.InclusionPromise{SignedEntryTimestamp: set}
		}
	case shapeRekorV2TSA, shapeRekorV2Only:
		tle = s.rekorV2Entry(t, leaf, pae, sig)
	default:
		t.Fatalf("unknown shape %d", shape)
	}
	if tle.InclusionProof == nil {
		t.Fatal("crafted entry has no inclusion proof")
	}

	vm := &protobundle.VerificationMaterial{
		Content:     &protobundle.VerificationMaterial_Certificate{Certificate: &protocommon.X509Certificate{RawBytes: leaf.Raw}},
		TlogEntries: []*protorekor.TransparencyLogEntry{tle},
	}
	if shape == shapeRekorV1ProofTSA || shape == shapeRekorV2TSA {
		tsr, err := s.TimestampResponse(sig)
		if err != nil {
			t.Fatal(err)
		}
		vm.TimestampVerificationData = &protobundle.TimestampVerificationData{
			Rfc3161Timestamps: []*protocommon.RFC3161SignedTimestamp{{SignedTimestamp: tsr}},
		}
	}
	pb := &protobundle.Bundle{
		MediaType:            "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: vm,
		Content: &protobundle.Bundle_DsseEnvelope{DsseEnvelope: &protodsse.Envelope{
			Payload:     statement,
			PayloadType: payloadType,
			Signatures:  []*protodsse.Signature{{Sig: sig}},
		}},
	}
	out, err := protojson.Marshal(pb)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// virtualBundleJSON signs statement as san/issuer, with the release
// workflow's certificate extensions for upgradeTestTag, in today's GitHub
// shape.
func virtualBundleJSON(t *testing.T, s *testSigstore, san, issuer string, statement []byte) []byte {
	t.Helper()
	cs := goodCertSpec(upgradeTestTag)
	cs.san, cs.issuer = san, issuer
	return s.bundleJSON(t, cs, statement, shapeRekorV1Promise)
}

func attestationsJSON(t *testing.T, bundles ...[]byte) []byte {
	t.Helper()
	var list []map[string]json.RawMessage
	for _, b := range bundles {
		list = append(list, map[string]json.RawMessage{"bundle": b})
	}
	out, err := json.Marshal(map[string]any{"attestations": list})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// newVirtualSigstore returns a test Sigstore and turns off upgradeRequireSCT
// for the test, because its certificates carry no SCT.
func newVirtualSigstore(t *testing.T) *testSigstore {
	t.Helper()
	s := newTestSigstore(t)
	old := upgradeRequireSCT
	upgradeRequireSCT = false
	t.Cleanup(func() { upgradeRequireSCT = old })
	return s
}

func TestUpgradeIdentityIsExact(t *testing.T) {
	const tag = upgradeTestTag
	const asset = "tool-guard-core_0.9.0_linux_amd64.tar.gz"
	sum := sha256.Sum256([]byte("archive bytes"))
	sha := hex.EncodeToString(sum[:])
	good := upgradeExpectedSAN(tag)

	cases := []struct {
		name    string
		san     string
		issuer  string
		prov    func(*provSpec)
		wantErr string
	}{
		{name: "accepted", san: good, issuer: upgradeOIDCIssuer},
		{name: "wrong issuer", san: good, issuer: "https://accounts.google.com", wantErr: `expected issuer value "https://token.actions.githubusercontent.com"`},
		{name: "issuer with trailing slash", san: good, issuer: upgradeOIDCIssuer + "/", wantErr: "expected issuer value"},
		{name: "other repository", san: "https://github.com/attacker/tool-guard-core/.github/workflows/release.yml@refs/tags/" + tag, issuer: upgradeOIDCIssuer, wantErr: "expected SAN value"},
		{name: "fork with same name", san: "https://github.com/dimaggi-ai-fork/tool-guard-core/.github/workflows/release.yml@refs/tags/" + tag, issuer: upgradeOIDCIssuer, wantErr: "expected SAN value"},
		{name: "other workflow", san: "https://github.com/dimaggi-ai/tool-guard-core/.github/workflows/ci.yml@refs/tags/" + tag, issuer: upgradeOIDCIssuer, wantErr: "expected SAN value"},
		{name: "other tag", san: upgradeExpectedSAN("v0.8.1"), issuer: upgradeOIDCIssuer, wantErr: "expected SAN value"},
		{name: "tag with suffix", san: good + "-rc1", issuer: upgradeOIDCIssuer, wantErr: "expected SAN value"},
		{name: "branch ref", san: "https://github.com/dimaggi-ai/tool-guard-core/.github/workflows/release.yml@refs/heads/main", issuer: upgradeOIDCIssuer, wantErr: "expected SAN value"},
		{name: "predicate type", san: good, issuer: upgradeOIDCIssuer, prov: func(p *provSpec) { p.predicateType = "https://slsa.dev/provenance/v0.2" }, wantErr: "predicate type"},
		{name: "provenance ref", san: good, issuer: upgradeOIDCIssuer, prov: func(p *provSpec) { p.ref = "refs/tags/v0.8.1" }, wantErr: "provenance workflow ref"},
		{name: "provenance repository", san: good, issuer: upgradeOIDCIssuer, prov: func(p *provSpec) { p.repository = "https://github.com/attacker/tool-guard-core" }, wantErr: "provenance workflow repository"},
		{name: "provenance path", san: good, issuer: upgradeOIDCIssuer, prov: func(p *provSpec) { p.path = ".github/workflows/ci.yml" }, wantErr: "provenance workflow path"},
		{name: "subject name", san: good, issuer: upgradeOIDCIssuer, prov: func(p *provSpec) { p.subjects[0].name = "tool-guard-core_0.9.0_darwin_amd64.tar.gz" }, wantErr: "statement names"},
		{name: "subject digest", san: good, issuer: upgradeOIDCIssuer, prov: func(p *provSpec) { p.subjects[0].sha = strings.Repeat("0", 64) }, wantErr: "digest"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vs := newVirtualSigstore(t)
			spec := goodProvSpec(tag, provSubject{asset, sha})
			if tc.prov != nil {
				tc.prov(&spec)
			}
			b := virtualBundleJSON(t, vs, tc.san, tc.issuer, spec.statement(t))
			prov, err := verifyUpgradeBundle(b, vs, sum[:], asset, tag)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
				if prov.san != good || prov.issuer != upgradeOIDCIssuer {
					t.Fatalf("prov = %+v", prov)
				}
				return
			}
			if err == nil {
				t.Fatalf("accepted; want an error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v; want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// TestUpgradePinsCertificateExtensions checks that the repository and its
// owner are pinned by the numeric IDs in the certificate, so a repository
// re-created under the same name after a rename or deletion does not pass,
// and that the other GitHub Actions extensions name a push of the tag on a
// GitHub-hosted runner in this repository.
func TestUpgradePinsCertificateExtensions(t *testing.T) {
	const tag = upgradeTestTag
	const asset = "tool-guard-core_0.9.0_linux_amd64.tar.gz"
	sum := sha256.Sum256([]byte("archive bytes"))
	sha := hex.EncodeToString(sum[:])

	cases := []struct {
		name    string
		edit    func(*certificate.Extensions)
		wantErr string
	}{
		{name: "accepted", edit: func(*certificate.Extensions) {}},
		{name: "repository re-created under the same name", edit: func(e *certificate.Extensions) { e.SourceRepositoryIdentifier = "999999999" }, wantErr: `SourceRepositoryIdentifier to be "1264439507"`},
		{name: "repository ID missing", edit: func(e *certificate.Extensions) { e.SourceRepositoryIdentifier = "" }, wantErr: `SourceRepositoryIdentifier to be "1264439507"`},
		{name: "owner re-registered under the same name", edit: func(e *certificate.Extensions) { e.SourceRepositoryOwnerIdentifier = "1" }, wantErr: `SourceRepositoryOwnerIdentifier to be "317975924"`},
		{name: "owner ID missing", edit: func(e *certificate.Extensions) { e.SourceRepositoryOwnerIdentifier = "" }, wantErr: `SourceRepositoryOwnerIdentifier to be "317975924"`},
		{name: "repository URI", edit: func(e *certificate.Extensions) { e.SourceRepositoryURI = "https://github.com/attacker/tool-guard-core" }, wantErr: `SourceRepositoryURI to be "https://github.com/dimaggi-ai/tool-guard-core"`},
		{name: "repository ref", edit: func(e *certificate.Extensions) { e.SourceRepositoryRef = "refs/heads/main" }, wantErr: `SourceRepositoryRef to be "refs/tags/v0.9.0"`},
		{name: "build trigger", edit: func(e *certificate.Extensions) { e.BuildTrigger = "workflow_dispatch" }, wantErr: `BuildTrigger to be "push"`},
		{name: "self-hosted runner", edit: func(e *certificate.Extensions) { e.RunnerEnvironment = "self-hosted" }, wantErr: `RunnerEnvironment to be "github-hosted"`},
		{name: "build signer URI", edit: func(e *certificate.Extensions) {
			e.BuildSignerURI = "https://github.com/dimaggi-ai/tool-guard-core/.github/workflows/ci.yml@refs/tags/v0.9.0"
		}, wantErr: `BuildSignerURI to be "https://github.com/dimaggi-ai/tool-guard-core/.github/workflows/release.yml@refs/tags/v0.9.0"`},
		{name: "run in another repository", edit: func(e *certificate.Extensions) {
			e.RunInvocationURI = "https://github.com/attacker/tool-guard-core/actions/runs/1/attempts/1"
		}, wantErr: "run invocation URI"},
		{name: "run URI prefix only as a substring", edit: func(e *certificate.Extensions) {
			e.RunInvocationURI = "https://github.com/dimaggi-ai/tool-guard-core/actions/runs-evil/1"
		}, wantErr: "run invocation URI"},
		{name: "run URI missing", edit: func(e *certificate.Extensions) { e.RunInvocationURI = "" }, wantErr: "run invocation URI"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vs := newVirtualSigstore(t)
			cs := goodCertSpec(tag)
			tc.edit(&cs.ext)
			b := vs.bundleJSON(t, cs, goodProvSpec(tag, provSubject{asset, sha}).statement(t), shapeRekorV1Promise)
			_, err := verifyUpgradeBundle(b, vs, sum[:], asset, tag)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("accepted; want an error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v; want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// TestUpgradeFixtureCertificatesCarryPinnedExtensions reads the extensions of
// the real v0.8.0 and v0.8.1 certificates, so the pinned values are the ones
// GitHub Actions puts there.
func TestUpgradeFixtureCertificatesCarryPinnedExtensions(t *testing.T) {
	for _, tc := range []struct{ file, tag string }{
		{"attestations-v0.8.0-linux_amd64.json", "v0.8.0"},
		{"attestations-v0.8.1-linux_amd64.json", "v0.8.1"},
	} {
		t.Run(tc.tag, func(t *testing.T) {
			var b bundle.Bundle
			if err := b.UnmarshalJSON(fixtureBundle(t, tc.file)); err != nil {
				t.Fatal(err)
			}
			vc, err := b.VerificationContent()
			if err != nil {
				t.Fatal(err)
			}
			sum, err := certificate.SummarizeCertificate(vc.Certificate())
			if err != nil {
				t.Fatal(err)
			}
			e := sum.Extensions
			t.Logf("SAN                             %s", sum.SubjectAlternativeName)
			t.Logf("Issuer                          %s", e.Issuer)
			t.Logf("SourceRepositoryIdentifier      %s", e.SourceRepositoryIdentifier)
			t.Logf("SourceRepositoryOwnerIdentifier %s", e.SourceRepositoryOwnerIdentifier)
			t.Logf("SourceRepositoryURI             %s", e.SourceRepositoryURI)
			t.Logf("SourceRepositoryOwnerURI        %s", e.SourceRepositoryOwnerURI)
			t.Logf("SourceRepositoryRef             %s", e.SourceRepositoryRef)
			t.Logf("SourceRepositoryDigest          %s", e.SourceRepositoryDigest)
			t.Logf("BuildTrigger                    %s", e.BuildTrigger)
			t.Logf("RunnerEnvironment               %s", e.RunnerEnvironment)
			t.Logf("BuildSignerURI                  %s", e.BuildSignerURI)
			t.Logf("BuildConfigURI                  %s", e.BuildConfigURI)
			t.Logf("RunInvocationURI                %s", e.RunInvocationURI)
			t.Logf("Visibility                      %s", e.SourceRepositoryVisibilityAtSigning)
			want := map[string][2]string{
				"SourceRepositoryIdentifier":      {e.SourceRepositoryIdentifier, "1264439507"},
				"SourceRepositoryOwnerIdentifier": {e.SourceRepositoryOwnerIdentifier, "317975924"},
				"SourceRepositoryURI":             {e.SourceRepositoryURI, "https://github.com/dimaggi-ai/tool-guard-core"},
				"SourceRepositoryRef":             {e.SourceRepositoryRef, "refs/tags/" + tc.tag},
				"BuildTrigger":                    {e.BuildTrigger, "push"},
				"RunnerEnvironment":               {e.RunnerEnvironment, "github-hosted"},
				"BuildSignerURI":                  {e.BuildSignerURI, upgradeExpectedSAN(tc.tag)},
			}
			for k, v := range want {
				if v[0] != v[1] {
					t.Errorf("%s = %q, want %q", k, v[0], v[1])
				}
			}
			if !strings.HasPrefix(e.RunInvocationURI, "https://github.com/dimaggi-ai/tool-guard-core/actions/runs/") {
				t.Errorf("RunInvocationURI = %q", e.RunInvocationURI)
			}
		})
	}
}

// TestUpgradeTimestampSources checks which bundle shapes establish a
// verified time. A Rekor v2 entry has no signed entry timestamp, so its time
// comes from an RFC 3161 timestamp authority; a bundle with neither fails.
func TestUpgradeTimestampSources(t *testing.T) {
	const tag = upgradeTestTag
	const asset = "tool-guard-core_0.9.0_linux_amd64.tar.gz"
	sum := sha256.Sum256([]byte("archive bytes"))
	sha := hex.EncodeToString(sum[:])
	for _, tc := range []struct {
		name       string
		shape      tlogShape
		wantSource string
		wantErr    string
	}{
		{"Rekor v1 with inclusion promise", shapeRekorV1Promise, "transparency log", ""},
		{"Rekor v1 inclusion proof and RFC 3161 timestamp", shapeRekorV1ProofTSA, "timestamp authority", ""},
		{"Rekor v2 and RFC 3161 timestamp", shapeRekorV2TSA, "timestamp authority", ""},
		{"Rekor v1 inclusion proof without any timestamp", shapeRekorV1ProofOnly, "", "threshold not met"},
		{"Rekor v2 without any timestamp", shapeRekorV2Only, "", "threshold not met"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vs := newVirtualSigstore(t)
			b := vs.bundleJSON(t, goodCertSpec(tag), goodProvSpec(tag, provSubject{asset, sha}).statement(t), tc.shape)
			prov, err := verifyUpgradeBundle(b, vs, sum[:], asset, tag)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
				if !strings.HasPrefix(prov.timestampSource, tc.wantSource) || prov.timestamp.IsZero() {
					t.Fatalf("timestamp %s from %q; want a time from the %s", prov.timestamp, prov.timestampSource, tc.wantSource)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v; want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// TestUpgradeGenuineBundleWithoutPromiseFails removes the inclusion promise
// from the real v0.8.1 bundle. Its inclusion proof still verifies, but the
// bundle then holds no signed time at all, so it must fail.
func TestUpgradeGenuineBundleWithoutPromiseFails(t *testing.T) {
	var b map[string]any
	if err := json.Unmarshal(fixtureBundle(t, "attestations-v0.8.1-linux_amd64.json"), &b); err != nil {
		t.Fatal(err)
	}
	vm := b["verificationMaterial"].(map[string]any)
	entries := vm["tlogEntries"].([]any)
	entry := entries[0].(map[string]any)
	if _, ok := entry["inclusionPromise"]; !ok {
		t.Fatal("fixture has no inclusion promise to remove")
	}
	if _, ok := entry["inclusionProof"]; !ok {
		t.Fatal("fixture has no inclusion proof")
	}
	if _, ok := vm["timestampVerificationData"]; ok {
		delete(vm, "timestampVerificationData")
	}
	delete(entry, "inclusionPromise")
	stripped, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	_, err = verifyUpgradeBundle(stripped, fixtureTrustedRoot(t), mustHex(t, v081LinuxAmd64SHA), v081LinuxAmd64, "v0.8.1")
	if err == nil {
		t.Fatal("bundle without any signed time accepted")
	}
	if !strings.Contains(err.Error(), "threshold not met") {
		t.Fatalf("err = %v; want a timestamp threshold failure", err)
	}
	t.Logf("error: %v", err)
}

func TestUpgradeSCTRequiredByDefault(t *testing.T) {
	// A certificate without an embedded SCT, otherwise valid, fails while
	// upgradeRequireSCT is at its default.
	vs := newTestSigstore(t)
	const tag = upgradeTestTag
	const asset = "tool-guard-core_0.9.0_linux_amd64.tar.gz"
	sum := sha256.Sum256([]byte("archive bytes"))
	spec := goodProvSpec(tag, provSubject{asset, hex.EncodeToString(sum[:])})
	b := virtualBundleJSON(t, vs, upgradeExpectedSAN(tag), upgradeOIDCIssuer, spec.statement(t))
	_, err := verifyUpgradeBundle(b, vs, sum[:], asset, tag)
	if err == nil {
		t.Fatal("certificate without an SCT accepted")
	}
	if !strings.Contains(err.Error(), "signed certificate timestamp") {
		t.Fatalf("err = %v; want an SCT failure", err)
	}
}

// goodUpgradeResult returns sigstore-go's result for a valid bundle, for
// tests that change the result and call checkUpgradeResult directly.
func goodUpgradeResult(t *testing.T, shape tlogShape) (*verify.VerificationResult, []byte, string) {
	t.Helper()
	const tag = upgradeTestTag
	const asset = "tool-guard-core_0.9.0_linux_amd64.tar.gz"
	sum := sha256.Sum256([]byte("archive bytes"))
	vs := newVirtualSigstore(t)
	raw := vs.bundleJSON(t, goodCertSpec(tag), goodProvSpec(tag, provSubject{asset, hex.EncodeToString(sum[:])}).statement(t), shape)
	var b bundle.Bundle
	if err := b.UnmarshalJSON(raw); err != nil {
		t.Fatal(err)
	}
	result, err := upgradeSigstoreVerify(&b, vs, sum[:], tag)
	if err != nil {
		t.Fatalf("valid bundle rejected: %v", err)
	}
	if _, err := checkUpgradeResult(result, sum[:], asset, tag); err != nil {
		t.Fatalf("valid result rejected: %v", err)
	}
	return result, sum[:], asset
}

// TestUpgradeResultRechecksExtensions changes each pinned extension in a
// result sigstore-go accepted. checkUpgradeResult must refuse each change on
// its own, so the pin holds even if the sigstore-go policy check were lost.
func TestUpgradeResultRechecksExtensions(t *testing.T) {
	for _, tc := range []struct {
		name    string
		edit    func(*certificate.Extensions)
		wantErr string
	}{
		{"repository ID", func(e *certificate.Extensions) { e.SourceRepositoryIdentifier = "999999999" }, "source repository ID"},
		{"owner ID", func(e *certificate.Extensions) { e.SourceRepositoryOwnerIdentifier = "" }, "source repository owner ID"},
		{"repository URI", func(e *certificate.Extensions) { e.SourceRepositoryURI = "https://github.com/attacker/tool-guard-core" }, "source repository URI"},
		{"repository ref", func(e *certificate.Extensions) { e.SourceRepositoryRef = "refs/heads/main" }, "source repository ref"},
		{"build trigger", func(e *certificate.Extensions) { e.BuildTrigger = "workflow_dispatch" }, "build trigger"},
		{"runner environment", func(e *certificate.Extensions) { e.RunnerEnvironment = "self-hosted" }, "runner environment"},
		{"build signer URI", func(e *certificate.Extensions) { e.BuildSignerURI = "" }, "build signer URI"},
		{"run invocation URI", func(e *certificate.Extensions) {
			e.RunInvocationURI = "https://github.com/attacker/tool-guard-core/actions/runs/1/attempts/1"
		}, "run invocation URI"},
		{"issuer", func(e *certificate.Extensions) { e.Issuer = "https://accounts.google.com" }, "OIDC issuer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, digest, asset := goodUpgradeResult(t, shapeRekorV1Promise)
			tc.edit(&result.Signature.Certificate.Extensions)
			_, err := checkUpgradeResult(result, digest, asset, upgradeTestTag)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v; want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// TestUpgradeResultNeedsVerifiedTimestamp checks the timestamp types
// checkUpgradeResult accepts: a log timestamp or a timestamp authority's,
// never the current time and never a zero time.
func TestUpgradeResultNeedsVerifiedTimestamp(t *testing.T) {
	at := time.Unix(v081IntegratedEpoch, 0)
	for _, tc := range []struct {
		name       string
		ts         []verify.TimestampVerificationResult
		wantSource string
	}{
		{"log", []verify.TimestampVerificationResult{{Type: "Tlog", Timestamp: at}}, "transparency log"},
		{"timestamp authority", []verify.TimestampVerificationResult{{Type: "TimestampAuthority", URI: "https://timestamp.example", Timestamp: at}}, "timestamp authority https://timestamp.example"},
		{"log preferred", []verify.TimestampVerificationResult{{Type: "TimestampAuthority", Timestamp: at.Add(time.Second)}, {Type: "Tlog", Timestamp: at}}, "transparency log"},
		{"current time only", []verify.TimestampVerificationResult{{Type: "CurrentTime", Timestamp: at}}, ""},
		{"zero time", []verify.TimestampVerificationResult{{Type: "Tlog"}, {Type: "TimestampAuthority"}}, ""},
		{"none", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, digest, asset := goodUpgradeResult(t, shapeRekorV1Promise)
			result.VerifiedTimestamps = tc.ts
			prov, err := checkUpgradeResult(result, digest, asset, upgradeTestTag)
			if tc.wantSource == "" {
				if err == nil || !strings.Contains(err.Error(), "no transparency-log or timestamp-authority timestamp") {
					t.Fatalf("err = %v; want a missing-timestamp error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("rejected: %v", err)
			}
			if prov.timestampSource != tc.wantSource || !prov.timestamp.Equal(at) {
				t.Fatalf("timestamp %s from %q; want %s from %q", prov.timestamp, prov.timestampSource, at, tc.wantSource)
			}
		})
	}
}

// ── TUF cache ──────────────────────────────────────────────────────────────

func TestUpgradeTUFCacheDirCreatesPrivateDirs(t *testing.T) {
	base := t.TempDir()
	dir, err := upgradeTUFCacheDir(base, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(base, "tool-guard", "sigstore-tuf"); dir != want {
		t.Fatalf("dir = %s, want %s", dir, want)
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{filepath.Join(base, "tool-guard"), dir} {
			info, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o700 {
				t.Errorf("%s mode = %v, want 0700", p, info.Mode().Perm())
			}
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("cache dir holds %v (%v); the write probe must be removed", entries, err)
	}
	// A second call reuses the directories.
	if again, err := upgradeTUFCacheDir(base, nil); err != nil || again != dir {
		t.Fatalf("second call = %s, %v", again, err)
	}
	// A user cache directory that does not exist yet (~/.cache on a new
	// account) is created.
	fresh := filepath.Join(t.TempDir(), "home", ".cache")
	if got, err := upgradeTUFCacheDir(fresh, nil); err != nil || got != filepath.Join(fresh, "tool-guard", "sigstore-tuf") {
		t.Fatalf("missing user cache directory: %s, %v", got, err)
	}
}

func TestUpgradeTUFCacheDirRefusals(t *testing.T) {
	t.Run("no user cache directory", func(t *testing.T) {
		if _, err := upgradeTUFCacheDir("", errors.New("$XDG_CACHE_HOME is relative")); err == nil || !strings.Contains(err.Error(), "no user cache directory") {
			t.Fatalf("err = %v", err)
		}
		if _, err := upgradeTUFCacheDir("", nil); err == nil {
			t.Fatal("empty cache directory accepted")
		}
	})
	t.Run("read-only cache directory", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Getuid() == 0 {
			t.Skip("needs POSIX permissions and a non-root user")
		}
		base := t.TempDir()
		if err := os.Chmod(base, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(base, 0o700) })
		_, err := upgradeTUFCacheDir(base, nil)
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("err = %v; want permission denied", err)
		}
	})
	t.Run("read-only sigstore-tuf", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Getuid() == 0 {
			t.Skip("needs POSIX permissions and a non-root user")
		}
		base := t.TempDir()
		dir := filepath.Join(base, "tool-guard", "sigstore-tuf")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, 0o700) })
		_, err := upgradeTUFCacheDir(base, nil)
		if err == nil || !strings.Contains(err.Error(), "not writable") {
			t.Fatalf("err = %v; want not writable", err)
		}
	})
	for _, link := range []string{"tool-guard", "sigstore-tuf"} {
		t.Run("symlinked "+link, func(t *testing.T) {
			base := t.TempDir()
			elsewhere := t.TempDir()
			parent := base
			if link == "sigstore-tuf" {
				parent = filepath.Join(base, "tool-guard")
				if err := os.Mkdir(parent, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(elsewhere, filepath.Join(parent, link)); err != nil {
				t.Skipf("cannot create a symlink: %v", err)
			}
			_, err := upgradeTUFCacheDir(base, nil)
			if err == nil || !strings.Contains(err.Error(), "is a symlink") {
				t.Fatalf("err = %v; want a symlink refusal", err)
			}
			if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
				t.Fatalf("the symlink target was written to: %v", entries)
			}
		})
	}
	t.Run("sigstore-tuf is a file", func(t *testing.T) {
		base := t.TempDir()
		if err := os.Mkdir(filepath.Join(base, "tool-guard"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(base, "tool-guard", "sigstore-tuf"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := upgradeTUFCacheDir(base, nil); err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Fatalf("err = %v; want not a directory", err)
		}
	})
}

func TestUpgradeTUFOptions(t *testing.T) {
	cached := upgradeTUFOptions("/some/cache")
	if cached.CachePath != "/some/cache" || cached.DisableLocalCache {
		t.Fatalf("with a cache dir: CachePath=%q DisableLocalCache=%v", cached.CachePath, cached.DisableLocalCache)
	}
	mem := upgradeTUFOptions("")
	if !mem.DisableLocalCache {
		t.Fatal("without a cache dir the TUF client must keep its cache in memory")
	}
	for _, o := range []*tuf.Options{cached, mem} {
		if o.RepositoryBaseURL != tuf.DefaultMirror || len(o.Root) == 0 {
			t.Fatalf("mirror %q, embedded root %d bytes", o.RepositoryBaseURL, len(o.Root))
		}
	}
}

// TestUpgradeTrustedMaterialCacheChoice runs sigstorePublicGoodTrustedMaterial
// with the TUF fetch replaced, and checks which cache directory each attempt
// gets and what it prints.
func TestUpgradeTrustedMaterialCacheChoice(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("sets XDG_CACHE_HOME, which only Linux reads for os.UserCacheDir")
	}
	fakeRoot := fixtureTrustedRoot(t)
	run := func(t *testing.T, cacheBase string, failCached bool) (calls []string, stderr string, err error) {
		t.Helper()
		t.Setenv("XDG_CACHE_HOME", cacheBase)
		old := upgradeFetchTrustedRoot
		t.Cleanup(func() { upgradeFetchTrustedRoot = old })
		upgradeFetchTrustedRoot = func(dir string) (root.TrustedMaterial, error) {
			calls = append(calls, dir)
			if dir != "" && failCached {
				return nil, errors.New("cached metadata is corrupt")
			}
			return fakeRoot, nil
		}
		var buf strings.Builder
		tm, err := sigstorePublicGoodTrustedMaterial(context.Background(), &buf)
		if err == nil && tm != fakeRoot {
			t.Fatalf("trusted material = %v, want the fetched root", tm)
		}
		return calls, buf.String(), err
	}

	t.Run("usable cache", func(t *testing.T) {
		base := t.TempDir()
		calls, stderr, err := run(t, base, false)
		want := filepath.Join(base, "tool-guard", "sigstore-tuf")
		if err != nil || len(calls) != 1 || calls[0] != want || stderr != "" {
			t.Fatalf("calls %q, stderr %q, err %v; want one call with %s and no notice", calls, stderr, err, want)
		}
	})
	t.Run("symlinked tool-guard", func(t *testing.T) {
		base, elsewhere := t.TempDir(), t.TempDir()
		if err := os.Symlink(elsewhere, filepath.Join(base, "tool-guard")); err != nil {
			t.Fatal(err)
		}
		calls, stderr, err := run(t, base, false)
		t.Logf("stderr: %s", stderr)
		if err != nil || len(calls) != 1 || calls[0] != "" {
			t.Fatalf("calls %q, err %v; want one call without a cache", calls, err)
		}
		if !strings.HasPrefix(stderr, "upgrade: not using a Sigstore TUF cache (") || !strings.Contains(stderr, "is a symlink") || strings.Count(stderr, "\n") != 1 {
			t.Fatalf("stderr = %q; want one notice line naming the symlink", stderr)
		}
		if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
			t.Fatalf("the symlink target was written to: %v", entries)
		}
	})
	t.Run("read-only cache", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root ignores directory permissions")
		}
		base := t.TempDir()
		if err := os.Chmod(base, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(base, 0o700) })
		calls, stderr, err := run(t, base, false)
		t.Logf("stderr: %s", stderr)
		if err != nil || len(calls) != 1 || calls[0] != "" {
			t.Fatalf("calls %q, err %v; want one call without a cache", calls, err)
		}
		if !strings.Contains(stderr, "permission denied") || strings.Count(stderr, "\n") != 1 {
			t.Fatalf("stderr = %q; want one notice line naming the permission error", stderr)
		}
	})
	t.Run("update with the cache fails", func(t *testing.T) {
		base := t.TempDir()
		calls, stderr, err := run(t, base, true)
		t.Logf("stderr: %s", stderr)
		want := filepath.Join(base, "tool-guard", "sigstore-tuf")
		if err != nil || len(calls) != 2 || calls[0] != want || calls[1] != "" {
			t.Fatalf("calls %q, err %v; want the cache, then no cache", calls, err)
		}
		if !strings.Contains(stderr, "cached metadata is corrupt") || strings.Count(stderr, "\n") != 1 {
			t.Fatalf("stderr = %q; want one notice line with the cause", stderr)
		}
	})
}
