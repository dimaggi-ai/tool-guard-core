package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

func wc(w *domain.WriteClassify) domain.Condition { return domain.Condition{WriteClassify: w} }

func TestWriteClassify_AllowedDeniedPrefixes(t *testing.T) {
	dir := t.TempDir()
	allowed := filepath.Join(dir, "workspace")
	protected := filepath.Join(dir, "guard")

	cond := wc(&domain.WriteClassify{Require: domain.WriteRequire{
		AllowedPathPrefixes: []string{allowed},
		DeniedPathPrefixes:  []string{protected},
	}})

	inside := map[string]interface{}{"parameters.file_path": filepath.Join(allowed, "a.txt")}
	if EvalCondition(cond, inside) {
		t.Error("write inside the allowed prefix should not fire")
	}
	outside := map[string]interface{}{"parameters.file_path": filepath.Join(dir, "elsewhere/a.txt")}
	if !EvalCondition(cond, outside) {
		t.Error("write outside all allowed prefixes should fire")
	}
	denied := map[string]interface{}{"parameters.file_path": filepath.Join(protected, "policy.yaml")}
	if !EvalCondition(cond, denied) {
		t.Error("write under a denied prefix should fire")
	}
}

func TestWriteClassify_MaxBytesAndContent(t *testing.T) {
	cond := wc(&domain.WriteClassify{Require: domain.WriteRequire{
		MaxBytes:           10,
		DeniedContentRegex: []string{`(?i)BEGIN RSA PRIVATE KEY`},
	}})
	over := map[string]interface{}{"parameters.file_path": "/tmp/x", "parameters.content": "this is way more than ten bytes"}
	if !EvalCondition(cond, over) {
		t.Error("content over max_bytes should fire")
	}
	under := map[string]interface{}{"parameters.file_path": "/tmp/x", "parameters.content": "short"}
	if EvalCondition(cond, under) {
		t.Error("small content should not fire")
	}
	secret := map[string]interface{}{"parameters.file_path": "/tmp/x", "parameters.content": "-----BEGIN RSA PRIVATE KEY-----"}
	if !EvalCondition(cond, secret) {
		t.Error("content matching a denied pattern should fire")
	}
}

func TestWriteClassify_RelativePathResolvesToCwd(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	cond := wc(&domain.WriteClassify{Require: domain.WriteRequire{AllowedPathPrefixes: []string{wd}}})
	// A relative write resolves under the cwd → allowed.
	if EvalCondition(cond, map[string]interface{}{"parameters.file_path": "note.txt"}) {
		t.Error("relative write under the allowed cwd should not fire")
	}
	// An absolute write elsewhere → fires.
	if !EvalCondition(cond, map[string]interface{}{"parameters.file_path": "/etc/hosts"}) {
		t.Error("write outside the allowed prefix should fire")
	}
}

func TestWriteClassify_FailsClosedWhenNoPathButAllowSet(t *testing.T) {
	cond := wc(&domain.WriteClassify{Require: domain.WriteRequire{AllowedPathPrefixes: []string{"/srv"}}})
	// A write tool call with no extractable path, but an allow-list is set.
	if !EvalCondition(cond, map[string]interface{}{"parameters.content": "x"}) {
		t.Error("no write path + allowed_path_prefixes set should fail closed (fire)")
	}
}

func TestWriteClassify_ContentFromAlternateKeys(t *testing.T) {
	cond := wc(&domain.WriteClassify{Require: domain.WriteRequire{MaxBytes: 5}})
	// Edit tools carry the bytes in new_string, not content — the cap must
	// still see them.
	if !EvalCondition(cond, map[string]interface{}{"parameters.new_string": "way over five"}) {
		t.Error("oversize new_string content should fire the max_bytes cap")
	}
	// apply_patch carries the bytes in patch.
	if !EvalCondition(cond, map[string]interface{}{"parameters.patch": "0123456789"}) {
		t.Error("oversize patch content should fire the max_bytes cap")
	}
}

func TestWriteClassify_FailsClosedWhenContentPredicateSetButNoContent(t *testing.T) {
	// A content predicate is set but the call carries no readable content
	// field at all → fail closed (we can't confirm the bytes are safe).
	cond := wc(&domain.WriteClassify{Require: domain.WriteRequire{MaxBytes: 100}})
	if !EvalCondition(cond, map[string]interface{}{"parameters.file_path": "/tmp/x"}) {
		t.Error("content predicate set + no content field should fail closed (fire)")
	}
	// A non-string content value (object) is unreadable → fail closed too.
	nonString := map[string]interface{}{"parameters.content": map[string]interface{}{"nested": 1}}
	if !EvalCondition(cond, nonString) {
		t.Error("non-string content should fail closed (fire)")
	}
}

// TestWriteClassify_AllowListDeniesSymlinkEscape pins a pre-release fix: the
// allow-list check used to accept a write if ANY canonical candidate matched
// an allowed prefix, so a symlink inside the allowed workspace pointing
// outside it (workspace/evil -> /secret) let the lexical candidate
// ("workspace/evil/file.txt") satisfy the rule while the resolved candidate
// ("/secret/file.txt") escaped unchecked. Every candidate must now match.
func TestWriteClassify_AllowListDeniesSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	workspace := filepath.Join(base, "workspace")
	secret := filepath.Join(base, "secret")
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(secret, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(workspace, "evil")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	// The target must exist for symlink resolution to be unambiguous.
	target := filepath.Join(link, "exfil.txt")
	if err := os.WriteFile(filepath.Join(secret, "exfil.txt"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	cond := wc(&domain.WriteClassify{Require: domain.WriteRequire{AllowedPathPrefixes: []string{workspace}}})
	if !EvalCondition(cond, map[string]interface{}{"parameters.file_path": target}) {
		t.Error("a write through an in-workspace symlink that resolves outside the allowed root must fire (deny)")
	}

	// A write that's genuinely inside the workspace (no escaping symlink)
	// must still be allowed — the fix must not overcorrect to fail-closed
	// on every write.
	plain := filepath.Join(workspace, "notes.txt")
	if EvalCondition(cond, map[string]interface{}{"parameters.file_path": plain}) {
		t.Error("a write genuinely inside the allowed prefix must not fire")
	}
}

func TestWriteClassify_ArrayAndNestedTargets(t *testing.T) {
	dir := t.TempDir()
	protected := filepath.Join(dir, "guard")
	cond := wc(&domain.WriteClassify{Require: domain.WriteRequire{DeniedPathPrefixes: []string{protected}}})

	arr := map[string]interface{}{"parameters.paths": []interface{}{
		filepath.Join(dir, "ok.txt"), filepath.Join(protected, "policy.yaml"),
	}}
	if !EvalCondition(cond, arr) {
		t.Error("an array write touching a denied prefix should fire")
	}
	nested := map[string]interface{}{"parameters.edits": []interface{}{
		map[string]interface{}{"file_path": filepath.Join(protected, "x")},
	}}
	if !EvalCondition(cond, nested) {
		t.Error("a nested edit touching a denied prefix should fire")
	}
}

func TestWriteClassify_DecoyEmptyContentCannotMaskOtherFields(t *testing.T) {
	cond := wc(&domain.WriteClassify{Require: domain.WriteRequire{
		MaxBytes:           100,
		DeniedContentRegex: []string{`(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----`},
	}})

	// H2 regression: decoy "content": "" must NOT mask a secret in "new_string".
	decoySecret := map[string]interface{}{
		"parameters.file_path":  "/tmp/ok.txt",
		"parameters.content":    "",
		"parameters.new_string": "-----BEGIN RSA PRIVATE KEY-----",
	}
	if !EvalCondition(cond, decoySecret) {
		t.Fatal("decoy empty content masked private key in new_string")
	}

	// PKCS#8 private key in new_string with decoy empty content.
	decoyPKCS8 := map[string]interface{}{
		"parameters.file_path":  "/tmp/ok.txt",
		"parameters.content":    "",
		"parameters.new_string": "-----BEGIN PRIVATE KEY-----",
	}
	if !EvalCondition(cond, decoyPKCS8) {
		t.Fatal("decoy empty content masked PKCS#8 private key in new_string")
	}

	// Decoy small content must not mask oversized patch.
	decoyOversize := map[string]interface{}{
		"parameters.file_path": "/tmp/ok.txt",
		"parameters.content":   "ok",
		"parameters.patch":     string(make([]byte, 120)),
	}
	if !EvalCondition(cond, decoyOversize) {
		t.Fatal("decoy small content masked oversized patch")
	}

	// Combined content fields exceeding MaxBytes must fire.
	combinedOver := map[string]interface{}{
		"parameters.file_path":  "/tmp/ok.txt",
		"parameters.content":    string(make([]byte, 60)),
		"parameters.new_string": string(make([]byte, 60)),
	}
	if !EvalCondition(cond, combinedOver) {
		t.Fatal("combined content+new_string over max_bytes should fire")
	}

	// Non-string secondary content field alongside string content must fail closed.
	decoyNonString := map[string]interface{}{
		"parameters.file_path":  "/tmp/ok.txt",
		"parameters.content":    "ok",
		"parameters.new_string": map[string]interface{}{"nested": true},
	}
	if !EvalCondition(cond, decoyNonString) {
		t.Fatal("non-string new_string alongside string content must fail closed")
	}
}

func TestWriteClassify_HonorsEnvelopeCwd(t *testing.T) {
	dir := t.TempDir()
	protected := filepath.Join(dir, "protected")
	workspace := filepath.Join(dir, "workspace")
	if err := os.MkdirAll(protected, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		t.Fatal(err)
	}

	// H3 regression: relative file_path with fields["cwd"] pointing at a denied dir must fire.
	denyCond := wc(&domain.WriteClassify{Require: domain.WriteRequire{
		DeniedPathPrefixes: []string{protected},
	}})
	if !EvalCondition(denyCond, map[string]interface{}{
		"cwd":                  protected,
		"parameters.file_path": "policy.yaml",
	}) {
		t.Fatal("relative file_path with cwd=protected must fire denied_path_prefixes")
	}

	// Also honor parameters.working_dir alias.
	if !EvalCondition(denyCond, map[string]interface{}{
		"parameters.working_dir": protected,
		"parameters.file_path":   "policy.yaml",
	}) {
		t.Fatal("relative file_path with parameters.working_dir=protected must fire")
	}

	// Allow-list with cwd=workspace should permit relative file inside workspace
	// even when the test process CWD is outside workspace.
	allowCond := wc(&domain.WriteClassify{Require: domain.WriteRequire{
		AllowedPathPrefixes: []string{workspace},
	}})
	if EvalCondition(allowCond, map[string]interface{}{
		"cwd":                  workspace,
		"parameters.file_path": "notes.txt",
	}) {
		t.Fatal("relative file_path inside cwd=workspace should be allowed")
	}
	if !EvalCondition(allowCond, map[string]interface{}{
		"cwd":                  protected,
		"parameters.file_path": "notes.txt",
	}) {
		t.Fatal("relative file_path inside cwd=protected should be denied by workspace allow-list")
	}
}
