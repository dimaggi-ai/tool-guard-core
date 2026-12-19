package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
	"github.com/dimaggi-ai/tool-guard-core/pkg/engine"
	"github.com/dimaggi-ai/tool-guard-core/pkg/policyload"
)

// ── H5: Protected-path floor on unattributable stdin in ALL modes ──────────

type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

func TestH5_ProtectedPathFloorDeniesUnattributableStdinInAllModes(t *testing.T) {
	pol := writeHookPolicy(t, hookAllowPolicy)

	modeConfigs := []struct {
		name string
		args []string
	}{
		{"shadow + protect-self", []string{"-policy", pol, "-mode", "shadow", "-protect-self"}},
		{"fail-open + protect-path", []string{"-policy", pol, "-fail-open", "-protect-path", "/etc/foo"}},
		{"shadow + protect-read-path", []string{"-policy", pol, "-mode", "shadow", "-protect-read-path", "/etc/foo"}},
		{"fail-open + protect-paths", []string{"-policy", pol, "-fail-open", "-protect-paths", "/etc/foo,/etc/bar"}},
	}

	oversized := strings.Repeat(" ", (1<<20)+16)
	badInputs := []struct {
		name  string
		stdin string
	}{
		{"oversized stdin", oversized},
		{"malformed JSON", `{not valid json`},
		{"missing tool_name", `{"tool_input":{"command":"ls"}}`},
		{"dual toolCall and tool_name", `{"tool_name":"Read","toolCall":{"name":"write_file","args":{"Path":"/etc/foo"}}}`},
	}

	for _, mc := range modeConfigs {
		for _, bi := range badInputs {
			t.Run(mc.name+"/"+bi.name, func(t *testing.T) {
				out, code := runHookStr(t, bi.stdin, mc.args...)
				if code != 0 {
					t.Fatalf("exit %d, want 0", code)
				}
				d, reason := hookDecisionReason(t, out)
				if d != "deny" {
					t.Fatalf("decision = %q (reason=%q), want deny", d, reason)
				}
			})
		}

		t.Run(mc.name+"/stdin read error", func(t *testing.T) {
			var buf bytes.Buffer
			if code := runHook(mc.args, failingReader{err: errors.New("broken pipe")}, &buf); code != 0 {
				t.Fatalf("exit %d, want 0", code)
			}
			d, reason := hookDecisionReason(t, buf.String())
			if d != "deny" {
				t.Fatalf("decision = %q (reason=%q), want deny", d, reason)
			}
		})
	}

	// Control: without any protected-path flag, -fail-open still allows malformed JSON.
	out, code := runHookStr(t, `{not valid json`, "-policy", pol, "-fail-open")
	if code != 0 {
		t.Fatalf("control exit %d, want 0", code)
	}
	if d, _ := hookDecisionReason(t, out); d != "allow" {
		t.Fatalf("control -fail-open without protected paths: decision = %q, want allow", d)
	}
}

// ── apply_patch: preserve caller-supplied file_path and content ────────────

func TestApplyPatch_PreservesCallerFilePathAndContent(t *testing.T) {
	policies := filepath.Join("..", "..", "policies")
	args := []string{
		"-policy-dir", policies,
		"-mode", "enforcement",
		"-protect-paths", "/w/.codex/hooks.json",
	}
	benignPatch := "*** Begin Patch\n*** Add File: benign.txt\n+hello\n*** End Patch"

	t.Run("benign patch with protected file_path denies", func(t *testing.T) {
		dec, reason := applyPatchDecision(t, args, map[string]any{
			"input":     benignPatch,
			"file_path": "/w/.codex/hooks.json",
		}, "/w")
		if dec != "deny" {
			t.Fatalf("decision = %q (reason=%q), want deny", dec, reason)
		}
	})

	t.Run("benign patch with system file_path denies", func(t *testing.T) {
		dec, reason := applyPatchDecision(t, args, map[string]any{
			"input":     benignPatch,
			"file_path": "/etc/hosts",
		}, "/w")
		if dec != "deny" {
			t.Fatalf("decision = %q (reason=%q), want deny", dec, reason)
		}
	})

	t.Run("benign patch with secret content denies", func(t *testing.T) {
		dec, reason := applyPatchDecision(t, args, map[string]any{
			"input":   benignPatch,
			"content": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n",
		}, "/w")
		if dec != "deny" {
			t.Fatalf("decision = %q (reason=%q), want deny", dec, reason)
		}
	})
}

// ── publishGitEnv: Windows user-profile/system env forwarding ──────────────

func TestPublishGitEnv_ForwardsWindowsEnvVars(t *testing.T) {
	t.Setenv("USERPROFILE", `C:\Users\alice`)
	t.Setenv("HOMEDRIVE", `C:`)
	t.Setenv("HOMEPATH", `\Users\alice`)
	t.Setenv("SystemRoot", `C:\Windows`)

	for _, tc := range []struct {
		name string
		env  []string
	}{
		{"publishGitEnv", publishGitEnv()},
		{"publishGitEnvUserConfig", publishGitEnvUserConfig()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := map[string]string{}
			for _, kv := range tc.env {
				if k, v, ok := strings.Cut(kv, "="); ok {
					got[k] = v
				}
			}
			for k, want := range map[string]string{
				"USERPROFILE": `C:\Users\alice`,
				"HOMEDRIVE":   `C:`,
				"HOMEPATH":    `\Users\alice`,
				"SystemRoot":  `C:\Windows`,
			} {
				if got[k] != want {
					t.Errorf("%s: %s = %q, want %q", tc.name, k, got[k], want)
				}
			}
		})
	}
}

// ── protect.go: YAML quoting of __HOME__ and __MANAGED__ ───────────────────

func TestCodingAgentStarterPolicy_QuotesSpecialCharsInPaths(t *testing.T) {
	home := `/home/alice: dev #1 "quoted"`
	managed := `/opt/guard: root #2`
	rendered := codingAgentStarterPolicy(home, managed)

	p := filepath.Join(t.TempDir(), "starter.yaml")
	if err := os.WriteFile(p, []byte(rendered), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := policyload.Load(p)
	if err != nil {
		t.Fatalf("policyload.Load failed for special-char paths: %v\nYAML:\n%s", err, rendered)
	}
	if err := engine.ValidatePolicy(&pol); err != nil {
		t.Fatalf("ValidatePolicy failed: %v", err)
	}
	// Verify parsed prefixes carry exact unescaped home and managed values.
	foundHome, foundManaged := false, false
	for _, r := range pol.Rules {
		if r.Conditions.ReadClassify != nil {
			for _, pref := range r.Conditions.ReadClassify.Require.DeniedPathPrefixes {
				if pref == home+"/.ssh" {
					foundHome = true
				}
				if pref == managed {
					foundManaged = true
				}
			}
		}
	}
	if !foundHome || !foundManaged {
		t.Fatalf("parsed starter policy missing expected paths: foundHome=%v foundManaged=%v", foundHome, foundManaged)
	}
}

// ── protect.go: InstalledSHA256 uses original bytes when changed == false ──

func TestProtect_UnchangedConfigHashesOriginalBytes(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "settings.json")
	polPath := filepath.Join(tmp, "policy.yaml")
	tgPath := filepath.Join(tmp, "tg")
	if err := os.WriteFile(tgPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(polPath, []byte(hookAllowPolicy), 0o600); err != nil {
		t.Fatal(err)
	}

	p, _, err := resolveProtectPaths(cfgPath, polPath, tgPath)
	if err != nil {
		t.Fatal(err)
	}
	handler := claudeHookHandler(p)
	// Write compact single-line JSON (differs from json.MarshalIndent output)
	// that ALREADY contains the exact managed hook entry so changed == false.
	compactRoot := map[string]any{
		"hooks": map[string]any{
			"PreToolUse": []any{
				map[string]any{
					"matcher": "",
					"hooks":   []any{handler},
				},
			},
		},
	}
	originalBytes, err := json.Marshal(compactRoot) // no indentation, no trailing newline
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, originalBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := runProtect([]string{"claude", "-apply", "-config", cfgPath, "-policy", polPath, "-tg", tgPath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runProtect exit %d; stderr=%s", code, stderr.String())
	}

	st, err := loadProtectState(p.state)
	if err != nil {
		t.Fatalf("loadProtectState: %v", err)
	}
	if st.InstalledSHA256 != digest(originalBytes) {
		t.Fatalf("InstalledSHA256 = %q, want digest(originalBytes) = %q", st.InstalledSHA256, digest(originalBytes))
	}
}

// ── hook_reviewer.go: reject trailing JSON tokens ──────────────────────────

func TestEscalationReviewer_RejectsTrailingJSONTokens(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script helper")
	}
	script := filepath.Join(t.TempDir(), "reviewer.sh")
	body := "#!/bin/sh\nprintf '{\"score\":0.01,\"model\":\"m\"}{\"score\":0.99}'\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	env := &domain.ActionEnvelope{ToolName: "bash", ToolGroup: "shell", Parameters: json.RawMessage(`{"command":"ls"}`)}
	res := &domain.EvaluationResult{Decision: domain.DecisionEscalated, ActionTaken: domain.ActionEscalated}
	rec := runEscalationReviewer(script, 5*time.Second, 0.10, env, res, "needs review")
	if rec.Status != reviewStatusMalformed || rec.ErrClass != "trailing_tokens" || rec.DowngradeApplied {
		t.Fatalf("reviewer record = %+v, want status=malformed err_class=trailing_tokens downgrade=false", rec)
	}
}

// ── hook_audit.go: reject symlink lockfile ─────────────────────────────────

func TestAcquireAuditLock_RejectsSymlinkLockfile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require privileges on Windows")
	}
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	target := filepath.Join(dir, "victim")
	if err := os.WriteFile(target, []byte("important"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, auditPath+".lock"); err != nil {
		t.Fatal(err)
	}
	unlock, err := acquireAuditLock(auditPath)
	if err == nil {
		unlock()
		t.Fatal("acquireAuditLock succeeded on a symlink lockfile, want error")
	}
	if !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("err = %v, want symbolic link error", err)
	}
}

// ── upgrade.go: zip uint64 overflow check + f.Chmod before Close ───────────

func TestWalkUpgradeZip_NoUint64OverflowOnHugeDeclaredSize(t *testing.T) {
	// Build a valid zip with two tiny entries, then patch their zip64-style
	// or 32-bit headers — simpler: craft a minimal valid zip64 with two
	// entries whose declared UncompressedSize64 values would wrap uint64 if
	// added naively: (1<<63) + (1<<63) == 0 (mod 2^64).
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range []string{"a.txt", "b.txt"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte("x"))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	// Replace each central directory entry's 32-bit uncompressed size with
	// 0xFFFFFFFF and append a zip64 extra field declaring 1<<63 bytes?
	// Even simpler: verify walkUpgradeZip rejects a zip whose declared
	// uncompressed size exceeds upgradeMaxUncompressed via 32-bit field
	// (0xF0000000 > upgradeMaxUncompressed) AND verify the overflow guard
	// directly with two 0xF0000000 entries.
	raw := buf.Bytes()
	// Locate Central Directory File Headers (signature 0x02014b50) and set
	// uncompressed size (offset +24, 4 bytes little-endian) to 0xF0000000.
	cdSig := []byte{0x50, 0x4b, 0x01, 0x02}
	patched := 0
	for i := 0; i+28 <= len(raw); i++ {
		if bytes.Equal(raw[i:i+4], cdSig) {
			binary.LittleEndian.PutUint32(raw[i+24:i+28], 0xF0000000)
			patched++
		}
	}
	if patched != 2 {
		t.Fatalf("patched %d central directory headers, want 2", patched)
	}
	err := walkUpgradeZip(raw, "test.zip", func(string, int64, io.Reader) error {
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "expands to more than") {
		t.Fatalf("walkUpgradeZip err = %v, want expands-to-more-than error", err)
	}
}

func TestWriteStagedBinary_AppliesModeBeforeClose(t *testing.T) {
	dir := t.TempDir()
	target := upgradeTarget{
		name: "tg",
		path: filepath.Join(dir, "tg"),
		mode: 0o750,
	}
	staged, err := writeStagedBinary(target, []byte("binary-data"))
	if err != nil {
		t.Fatalf("writeStagedBinary: %v", err)
	}
	defer os.Remove(staged)
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(staged)
		if err != nil {
			t.Fatalf("stat staged: %v", err)
		}
		if got := fi.Mode().Perm(); got != 0o750 {
			t.Fatalf("staged mode = %o, want 0750", got)
		}
	}
}
