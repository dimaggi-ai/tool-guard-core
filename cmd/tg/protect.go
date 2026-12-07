package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/engine"
	"github.com/dimaggi-ai/tool-guard-core/pkg/policyload"
)

const (
	claudeTarget           = "claude"
	managedAgent           = "tool-guard-claude"
	minClaudeExecHookMajor = 2
	minClaudeExecHookMinor = 1
	minClaudeExecHookPatch = 139
)

// codingAgentStarterPolicyTemplate is the policy `tg protect` writes on a
// fresh install. __HOME__ and __MANAGED__ are replaced with absolute paths at
// install time. A rule prefix may also be written with a leading `~` — the
// engine expands it the same way it expands a parameter — but the starter
// spells the paths out so the installed file shows exactly what is protected
// on this machine, and so an operator can grep for it.
const codingAgentStarterPolicyTemplate = `schema_version: 1
policy_id: pol-coding-agent-baseline
status: approved
mode: enforcement
scope:
  # The shell surface and the read surface share one baseline file, so one
  # install governs both. Reads are listed because the agent CLI's own
  # "allowed working directories" prompt is not a boundary: a hook answer
  # replaces it, and it never constrains what a shell command opens.
  tool_names: [bash, shell, run_command, read, read_file, grep, glob, ls, list_directory, view_file]
  tool_groups: [shell, filesystem, filesystem_writes, network_egress]
rules:
  # ── Shell surface ────────────────────────────────────────────────────────
  # One reader parses the command (quotes, wrappers such as sudo and env,
  # sh -c, eval, $(...), pipelines) and sorts it. Deny: downloaded or decoded
  # text piped into a shell or interpreter, a recursive delete or chmod of
  # the root, a system directory or a home directory, a write to a raw
  # device, a disk-format tool, a force-push to main, master, trunk,
  # production or release. Ask: any other recursive delete outside build and
  # temporary directories, a push to a protected branch or one that names no
  # branch, any other force-push, git reset --hard, git clean -f,
  # git branch -D, find -delete, and a command whose program name is an
  # expansion. Everything else runs. It reads text: a script written to a
  # file and run later is not seen.
  - rule_id: deny-destructive-shell-command
    rule_type: regex
    conditions:
      command_classify:
        field: parameters.command
        profile: coding_agent_deny
    effect: deny
    citation:
      excerpt: "Remote code piped into a shell, deletion of a system or home directory, raw device writes and force-pushes to a protected branch are forbidden."
  - rule_id: review-risky-shell-command
    rule_type: regex
    conditions:
      command_classify:
        field: parameters.command
        profile: coding_agent_ask
    effect: escalate
    citation:
      excerpt: "Recursive deletion outside build directories, pushes to a protected branch and history-discarding Git actions require human review."
  # ── Read surface ─────────────────────────────────────────────────────────
  # A baseline can only say two things without knowing the user's projects:
  # never put a credential store in front of the model, and ask before the
  # agent reads the configuration that governs it. Add an allowed_path_prefixes
  # rule for the checkouts a session may search — docs/protect.md, "Read
  # mediation".
  - rule_id: deny-credential-store-reads
    rule_type: path
    conditions:
      read_classify:
        require:
          denied_path_prefixes:
            - __HOME__/.ssh
            - __HOME__/.aws
            - __HOME__/.gnupg
            - __HOME__/.config/gh
            - __HOME__/.claude/.credentials.json
    effect: deny
    citation:
      excerpt: "Reading a credential store into the model context is forbidden."
  - rule_id: review-reads-of-agent-and-guard-configuration
    rule_type: path
    conditions:
      read_classify:
        require:
          # Narrow on purpose. The whole of __HOME__/.claude would escalate
          # every memory file, skill and project note the agent reads, which is
          # ordinary work; a settings or hook file is the guard's own rulebook
          # and reading it is the reconnaissance step of an evasion attempt.
          denied_path_prefixes:
            - __MANAGED__
            - __HOME__/.claude/settings.json
            - __HOME__/.claude/settings.local.json
            - __HOME__/.codex/config.toml
            - __HOME__/.codex/hooks.json
    effect: escalate
    citation:
      excerpt: "Reading the agent's or the guard's own configuration needs review."
  - rule_id: review-dotenv-reads
    rule_type: path
    conditions:
      read_classify:
        require:
          # The files that hold live credentials. .env.example and .env.sample
          # are templates and are not listed.
          denied_path_prefixes:
            - /**/.env
            - /**/.env.local
            - /**/.env.development
            - /**/.env.production
            - /**/.env.staging
    effect: escalate
    citation:
      excerpt: "A dotenv file holds credentials; reading one into the model context needs review."
  # ── Write surface ────────────────────────────────────────────────────────
  # The exists guards are not decoration: a classifier leaf fails closed, so
  # a rule keyed on write content would fire on a tool that carries its edit
  # in a shape the detector does not read. The guard limits the rule to calls
  # where content is actually attributable.
  - rule_id: deny-writing-a-private-key
    rule_type: secret
    conditions:
      and:
        - field: tool_group
          operator: eq
          value: filesystem_writes
        - or:
            - field: parameters.content
              operator: exists
              value: true
            - field: parameters.new_string
              operator: exists
              value: true
            - field: parameters.new_source
              operator: exists
              value: true
            - field: parameters.patch
              operator: exists
              value: true
        - write_classify:
            require:
              denied_content_regex:
                - '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----'
    effect: deny
    citation:
      excerpt: "A private key must not be written to disk by an agent."
  - rule_id: deny-writes-into-credential-directories
    rule_type: path
    conditions:
      and:
        - field: tool_group
          operator: eq
          value: filesystem_writes
        - field: parameters.file_path
          operator: exists
          value: true
        - write_classify:
            require:
              denied_path_prefixes:
                - __HOME__/.ssh
                - __HOME__/.aws
                - __HOME__/.gnupg
                - __HOME__/.config/gh
                # This policy and its audit log. The hook's -protect-self
                # also guards them and cannot be edited away.
                - __MANAGED__
    effect: deny
    citation:
      excerpt: "Credential directories and the guard's own files are not a place for an agent to write."
  # ── Egress surface ───────────────────────────────────────────────────────
  - rule_id: deny-cloud-metadata-endpoints
    rule_type: egress
    conditions:
      and:
        - field: tool_group
          operator: eq
          value: network_egress
        - http_classify:
            require:
              denied_hosts: ["169.254.169.254", "fd00:ec2::254", "metadata.google.internal", "metadata", "instance-metadata"]
    effect: deny
    citation:
      excerpt: "The cloud instance metadata endpoint hands out live credentials."
`

// codingAgentStarterPolicy renders the template for one machine. home is the
// user's home directory; managedRoot is the directory holding the policy and
// the audit chain.
func codingAgentStarterPolicy(home, managedRoot string) string {
	out := strings.ReplaceAll(codingAgentStarterPolicyTemplate, "__MANAGED__", managedRoot)
	return strings.ReplaceAll(out, "__HOME__", home)
}

type protectPaths struct {
	config string
	policy string
	audit  string
	backup string
	state  string
	tg     string
}

type protectState struct {
	Version          int      `json:"version"`
	Target           string   `json:"target"`
	ConfigPath       string   `json:"config_path"`
	PolicyPath       string   `json:"policy_path"`
	AuditPath        string   `json:"audit_path"`
	BackupPath       string   `json:"backup_path"`
	Command          string   `json:"command"`
	Args             []string `json:"args,omitempty"`
	InstalledSHA256  string   `json:"installed_sha256"`
	OriginalExisted  bool     `json:"original_existed"`
	OriginalMode     uint32   `json:"original_mode,omitempty"`
	ExactRestoreSafe bool     `json:"exact_restore_safe"`
}

type protectPlan struct {
	Action     string         `json:"action"`
	Target     string         `json:"target"`
	Apply      bool           `json:"apply"`
	Changed    bool           `json:"changed"`
	ConfigPath string         `json:"config_path"`
	PolicyPath string         `json:"policy_path,omitempty"`
	BackupPath string         `json:"backup_path,omitempty"`
	Config     map[string]any `json:"proposed_config,omitempty"`
}

func cmdProtect(args []string) int {
	return runProtect(args, os.Stdout, os.Stderr)
}

func runProtect(args []string, stdout, stderr io.Writer) int {
	target, rest, ok := protectTarget(args, stderr, "protect")
	if !ok {
		return 2
	}
	fs := flag.NewFlagSet("protect "+target, flag.ContinueOnError)
	fs.SetOutput(stderr)
	apply := fs.Bool("apply", false, "apply the displayed change (default is dry-run)")
	config := fs.String("config", "", "Claude settings.json path")
	policy := fs.String("policy", "", "existing policy YAML (default installs the coding-agent baseline)")
	tgPath := fs.String("tg", "", "tg executable path (default is this executable)")
	refreshPolicy := fs.Bool("refresh-policy", false, "replace an installed baseline policy with the one this tg ships; the old file is kept beside it as <name>.previous")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if *config == "" {
		if err := requireClaudeExecHookSupport(); err != nil {
			fmt.Fprintln(stderr, "protect:", err)
			return 1
		}
	}
	p, defaultPolicy, err := resolveProtectPaths(*config, *policy, *tgPath)
	if err != nil {
		fmt.Fprintln(stderr, "protect:", err)
		return 1
	}
	// Re-protect pins the existing install: the absolute policy and audit
	// paths recorded in managed state win over freshly resolved defaults, so
	// a root that becomes resolvable differently later (native dir created,
	// XDG_CONFIG_HOME changed) cannot silently abandon a customized policy or
	// start a new audit chain. An explicit -policy still overrides.
	if prior, priorErr := loadProtectState(p.state); priorErr == nil {
		if *policy == "" && prior.PolicyPath != "" {
			p.policy = prior.PolicyPath
		}
		if prior.AuditPath != "" {
			p.audit = prior.AuditPath
		}
	}
	original, existed, root, err := readJSONConfig(p.config)
	if err != nil {
		fmt.Fprintln(stderr, "protect:", err)
		return 1
	}
	handler := claudeHookHandler(p)
	proposed, changed, err := mergeClaudeHook(root, handler)
	if err != nil {
		fmt.Fprintln(stderr, "protect:", err)
		return 1
	}
	plan := protectPlan{Action: "protect", Target: target, Apply: *apply, Changed: changed, ConfigPath: p.config, PolicyPath: p.policy, BackupPath: p.backup, Config: proposed}
	if !*apply {
		return writePlan(stdout, plan)
	}
	prior, priorErr := loadProtectState(p.state)
	firstInstall := errors.Is(priorErr, os.ErrNotExist)
	if priorErr != nil && !firstInstall {
		fmt.Fprintln(stderr, "protect: existing protection state is unreadable:", priorErr)
		return 1
	}
	if defaultPolicy {
		home, hErr := os.UserHomeDir()
		if hErr != nil || strings.TrimSpace(home) == "" {
			// The starter names the user's credential directories. With no home
			// it would write "/.ssh", a rule that protects nothing and looks
			// plausible in the installed file.
			fmt.Fprintln(stderr, "protect: cannot resolve the user home, so the starter policy cannot name the credential directories; pass -policy <file> with your own policy")
			return 1
		}
		starter := codingAgentStarterPolicy(home, filepath.Dir(p.policy))
		if err := writeIfAbsent(p.policy, []byte(starter), 0o600); err != nil {
			fmt.Fprintln(stderr, "protect:", err)
			return 1
		}
		// writeIfAbsent keeps a policy an earlier tg installed, because the
		// operator may have edited it. Say so, and replace it only on request.
		if installed, rErr := os.ReadFile(p.policy); rErr == nil && string(installed) != starter {
			if *refreshPolicy {
				if err := os.WriteFile(p.policy+".previous", installed, 0o600); err != nil {
					fmt.Fprintln(stderr, "protect:", err)
					return 1
				}
				if err := os.WriteFile(p.policy, []byte(starter), 0o600); err != nil {
					fmt.Fprintln(stderr, "protect:", err)
					return 1
				}
				fmt.Fprintf(stderr, "protect: replaced the baseline policy; the old file is %s.previous\n", p.policy)
			} else {
				fmt.Fprintf(stderr, "protect: kept the installed policy %s, which differs from the baseline this tg ships; run again with -refresh-policy to replace it\n", p.policy)
			}
		}
	} else if info, statErr := os.Stat(p.policy); statErr != nil || info.IsDir() {
		fmt.Fprintf(stderr, "protect: policy is not a readable file: %s\n", p.policy)
		return 1
	}
	policyToValidate, err := policyload.Load(p.policy)
	if err != nil {
		fmt.Fprintln(stderr, "protect: policy is invalid:", err)
		return 1
	}
	if err := engine.ValidatePolicy(&policyToValidate); err != nil {
		fmt.Fprintln(stderr, "protect: policy is invalid:", err)
		return 1
	}
	if firstInstall && existed {
		if err := writeIfAbsent(p.backup, original, 0o600); err != nil {
			fmt.Fprintln(stderr, "protect:", err)
			return 1
		}
	}
	encoded, err := json.MarshalIndent(proposed, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, "protect:", err)
		return 1
	}
	encoded = append(encoded, '\n')
	if err := os.MkdirAll(filepath.Dir(p.audit), 0o700); err != nil {
		fmt.Fprintln(stderr, "protect:", err)
		return 1
	}
	originalMode := uint32(0o600)
	if existed {
		if info, statErr := os.Stat(p.config); statErr == nil {
			originalMode = uint32(info.Mode().Perm())
		}
	}
	if changed {
		if err := atomicWrite(p.config, encoded, 0o600); err != nil {
			fmt.Fprintln(stderr, "protect:", err)
			return 1
		}
	}
	state := protectState{Version: 2, Target: target, ConfigPath: p.config, PolicyPath: p.policy, AuditPath: p.audit, BackupPath: p.backup, Command: p.tg, Args: claudeHookArgs(p), InstalledSHA256: digest(encoded), OriginalExisted: existed, OriginalMode: originalMode, ExactRestoreSafe: true}
	if !firstInstall {
		state.OriginalExisted = prior.OriginalExisted
		state.OriginalMode = prior.OriginalMode
		state.ExactRestoreSafe = prior.ExactRestoreSafe && digest(original) == prior.InstalledSHA256
	}
	stateBytes, _ := json.MarshalIndent(state, "", "  ")
	if err := atomicWrite(p.state, append(stateBytes, '\n'), 0o600); err != nil {
		if changed {
			if existed {
				_ = atomicWrite(p.config, original, os.FileMode(originalMode))
			} else {
				_ = os.Remove(p.config)
			}
		}
		fmt.Fprintln(stderr, "protect:", err)
		return 1
	}
	fmt.Fprintf(stdout, "protected claude: %s\npolicy: %s\naudit: %s\n", p.config, p.policy, p.audit)
	return 0
}

func cmdProtectStatus(args []string) int {
	return runProtectStatus(args, os.Stdout, os.Stderr)
}

func runProtectStatus(args []string, stdout, stderr io.Writer) int {
	target := claudeTarget
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		target, args = strings.ToLower(args[0]), args[1:]
	}
	if target != claudeTarget {
		fmt.Fprintf(stderr, "status: unsupported target %q (supported: claude)\n", target)
		return 2
	}
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	config := fs.String("config", "", "Claude settings.json path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	configPath, err := resolveConfigPath(*config)
	if err != nil {
		fmt.Fprintln(stderr, "status:", err)
		return 1
	}
	state, err := loadProtectState(configPath + ".tool-guard-state.json")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(stdout, "{\"target\":\"claude\",\"protected\":false,\"config_path\":%q}\n", configPath)
			return 3
		}
		fmt.Fprintln(stderr, "status:", err)
		return 1
	}
	raw, _, root, err := readJSONConfig(configPath)
	if err != nil {
		fmt.Fprintln(stderr, "status:", err)
		return 1
	}
	markerInstalled := hasManagedClaudeHook(root)
	executableOK := state.Version == 1 || validateTGExecutable(state.Command) == nil
	policyOK := validPolicyFile(state.PolicyPath)
	installed := markerInstalled && executableOK && policyOK
	result := map[string]any{"target": claudeTarget, "protected": installed, "config_path": configPath, "policy_path": state.PolicyPath, "drifted": digest(raw) != state.InstalledSHA256, "executable_ok": executableOK, "policy_ok": policyOK}
	b, _ := json.Marshal(result)
	fmt.Fprintln(stdout, string(b))
	if !installed {
		return 3
	}
	return 0
}

func cmdUnprotect(args []string) int {
	return runUnprotect(args, os.Stdout, os.Stderr)
}

func runUnprotect(args []string, stdout, stderr io.Writer) int {
	target, rest, ok := protectTarget(args, stderr, "unprotect")
	if !ok {
		return 2
	}
	fs := flag.NewFlagSet("unprotect "+target, flag.ContinueOnError)
	fs.SetOutput(stderr)
	apply := fs.Bool("apply", false, "apply the displayed removal (default is dry-run)")
	config := fs.String("config", "", "Claude settings.json path")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	configPath, err := resolveConfigPath(*config)
	if err != nil {
		fmt.Fprintln(stderr, "unprotect:", err)
		return 1
	}
	statePath := configPath + ".tool-guard-state.json"
	state, err := loadProtectState(statePath)
	if err != nil {
		fmt.Fprintln(stderr, "unprotect: no managed installation found:", err)
		return 1
	}
	raw, _, root, err := readJSONConfig(configPath)
	if err != nil {
		fmt.Fprintln(stderr, "unprotect:", err)
		return 1
	}
	cleaned, found, err := removeManagedClaudeHooks(root)
	if err != nil || !found {
		fmt.Fprintln(stderr, "unprotect: managed hook is missing; refusing to alter the configuration")
		return 1
	}
	plan := protectPlan{Action: "unprotect", Target: target, Apply: *apply, Changed: true, ConfigPath: configPath, BackupPath: state.BackupPath, Config: cleaned}
	if !*apply {
		return writePlan(stdout, plan)
	}
	if state.ExactRestoreSafe && digest(raw) == state.InstalledSHA256 {
		if state.OriginalExisted {
			backup, readErr := os.ReadFile(state.BackupPath)
			if readErr != nil {
				fmt.Fprintln(stderr, "unprotect: pristine backup unavailable; refusing exact restore:", readErr)
				return 1
			}
			mode := os.FileMode(state.OriginalMode)
			if mode == 0 {
				mode = 0o600
			}
			if err := atomicWrite(configPath, backup, mode); err != nil {
				fmt.Fprintln(stderr, "unprotect:", err)
				return 1
			}
		} else if err := os.Remove(configPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(stderr, "unprotect:", err)
			return 1
		}
	} else {
		encoded, marshalErr := json.MarshalIndent(cleaned, "", "  ")
		if marshalErr != nil {
			fmt.Fprintln(stderr, "unprotect:", marshalErr)
			return 1
		}
		mode := os.FileMode(0o600)
		if state.OriginalExisted && state.OriginalMode != 0 {
			mode = os.FileMode(state.OriginalMode)
		}
		if err := atomicWrite(configPath, append(encoded, '\n'), mode); err != nil {
			fmt.Fprintln(stderr, "unprotect:", err)
			return 1
		}
	}
	if err := os.Remove(statePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(stderr, "unprotect: hook removed, but state cleanup failed:", err)
		return 1
	}
	fmt.Fprintf(stdout, "unprotected claude: %s\n", configPath)
	return 0
}

func protectTarget(args []string, stderr io.Writer, verb string) (string, []string, bool) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintf(stderr, "%s: target is required (supported: claude)\n", verb)
		return "", nil, false
	}
	target := strings.ToLower(args[0])
	if target != claudeTarget {
		fmt.Fprintf(stderr, "%s: unsupported target %q (supported: claude)\n", verb, target)
		return "", nil, false
	}
	return target, args[1:], true
}

// resolveConfigPath resolves only the Claude settings path. status and
// unprotect use it instead of the full resolver: they operate on the
// config-adjacent managed state and its recorded absolute paths, so they must
// not depend on home-directory or platform-config-root resolution at all — an
// explicit -config keeps them working when HOME, USERPROFILE, XDG_CONFIG_HOME,
// and APPDATA are all unavailable.
func resolveConfigPath(configOverride string) (string, error) {
	config := configOverride
	if config == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		config = filepath.Join(home, ".claude", "settings.json")
	}
	return filepath.Abs(filepath.Clean(config))
}

func resolveProtectPaths(configOverride, policyOverride, tgOverride string) (protectPaths, bool, error) {
	config := configOverride
	if config == "" {
		// The home directory is only required to locate the default Claude
		// settings; an explicit -config must keep working when HOME or
		// USERPROFILE is unset but the platform config root is resolvable.
		home, err := os.UserHomeDir()
		if err != nil {
			return protectPaths{}, false, err
		}
		config = filepath.Join(home, ".claude", "settings.json")
	}
	tgPath := tgOverride
	if tgPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return protectPaths{}, false, err
		}
		tgPath = exe
	}
	defaultPolicy := policyOverride == ""
	policy := policyOverride
	base, err := resolveManagedRoot()
	if err != nil {
		return protectPaths{}, false, err
	}
	if defaultPolicy {
		policy = filepath.Join(base, "policies", "coding-agent-baseline.yaml")
	}
	abs := func(path string) (string, error) { return filepath.Abs(filepath.Clean(path)) }
	config, err = abs(config)
	if err != nil {
		return protectPaths{}, false, err
	}
	policy, err = abs(policy)
	if err != nil {
		return protectPaths{}, false, err
	}
	tgPath, err = abs(tgPath)
	if err != nil {
		return protectPaths{}, false, err
	}
	if err := validateTGExecutable(tgPath); err != nil {
		return protectPaths{}, false, err
	}
	return protectPaths{config: config, policy: policy, audit: filepath.Join(base, "audit", "claude.jsonl"), backup: config + ".tool-guard.bak", state: config + ".tool-guard-state.json", tg: tgPath}, defaultPolicy, nil
}

// resolveManagedRoot picks the directory holding the managed default policy
// and audit files. Fresh installs use the platform config root reported by
// os.UserConfigDir — $XDG_CONFIG_HOME (default ~/.config) on POSIX, %AppData%
// on Windows, ~/Library/Application Support on macOS. A pre-0.6.0 install at
// the legacy ~/.config/tool-guard root keeps winning while it shows evidence
// of a real managed install (a policies/ or audit/ subdirectory — a merely
// existing empty or stale directory is not evidence) and the native root does
// not exist, so a default re-protect on an old install still resolves to the
// files it actually wrote. Once the native root exists it wins. If the
// platform root cannot be resolved at all (e.g. %AppData% unset, relative
// $XDG_CONFIG_HOME), only an evidenced legacy install qualifies as a
// fallback — a fresh install must never be silently created in the legacy
// location; the resolution error is surfaced instead.
//
// The existence checks are best-effort snapshots (any filesystem probe is);
// re-protect additionally pins an existing install by reusing the absolute
// paths recorded in its managed state, so root re-resolution cannot move it.
func resolveManagedRoot() (string, error) {
	native, nativeErr := os.UserConfigDir()
	legacyRoot, legacyEvidence := legacyManagedRoot()
	if nativeErr != nil {
		if legacyEvidence {
			return legacyRoot, nil
		}
		return "", fmt.Errorf("cannot resolve a config root: %w", nativeErr)
	}
	nativeRoot := filepath.Join(native, "tool-guard")
	if legacyEvidence && legacyRoot != nativeRoot && !dirExists(nativeRoot) {
		return legacyRoot, nil
	}
	return nativeRoot, nil
}

// legacyManagedRoot reports the pre-0.6.0 managed root and whether it holds
// evidence of a real managed install: the policies/ directory (every default
// install wrote one) or the audit/ directory (every install appended there).
func legacyManagedRoot() (string, bool) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", false
	}
	root := filepath.Join(home, ".config", "tool-guard")
	// The root itself must also be a real directory: a symlinked
	// ~/.config/tool-guard would divert every managed write through the link
	// target. Ancestors above the root (~/.config, $HOME) are the platform's
	// layout and are deliberately not policed here.
	evidence := realDirExists(root) &&
		(realDirExists(filepath.Join(root, "policies")) || realDirExists(filepath.Join(root, "audit")))
	return root, evidence
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// realDirExists requires an actual directory (Lstat, no symlink following):
// legacy-install evidence must not be satisfiable by a planted symlink that
// would divert a fresh install's policy and audit files elsewhere.
func realDirExists(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir()
}

func validateTGExecutable(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("tg executable is unavailable: %w", err)
	}
	if info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0) {
		return fmt.Errorf("tg executable is not executable: %s", path)
	}
	if runtime.GOOS == "windows" && !strings.EqualFold(filepath.Ext(path), ".exe") {
		return fmt.Errorf("tg executable must be a real .exe on Windows: %s", path)
	}
	return nil
}

func requireClaudeExecHookSupport() error {
	claudePath, err := exec.LookPath("claude")
	if err != nil {
		return errors.New("Claude Code is not installed or not on PATH; install Claude Code >= 2.1.139, or use -config for an isolated/advanced profile")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, claudePath, "--version")
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return errors.New("Claude Code version check exceeded 5 seconds")
	}
	if err != nil {
		return fmt.Errorf("Claude Code version check failed: %w", err)
	}
	major, minor, patch, err := parseClaudeVersionOutput(string(out))
	if err != nil {
		return fmt.Errorf("cannot parse Claude Code version %q: %w", strings.TrimSpace(string(out)), err)
	}
	if versionLess(major, minor, patch, minClaudeExecHookMajor, minClaudeExecHookMinor, minClaudeExecHookPatch) {
		return fmt.Errorf("Claude Code %d.%d.%d is too old; exec-form hooks require >= 2.1.139", major, minor, patch)
	}
	return nil
}

func parseClaudeVersionOutput(output string) (int, int, int, error) {
	for _, field := range strings.Fields(output) {
		candidate := strings.Trim(field, "()[]{}<>,;:")
		major, minor, patch, err := parseThreePartVersion(candidate)
		if err == nil {
			return major, minor, patch, nil
		}
	}
	if strings.TrimSpace(output) == "" {
		return 0, 0, 0, errors.New("empty output")
	}
	return 0, 0, 0, errors.New("no major.minor.patch token found")
}

func parseThreePartVersion(version string) (int, int, int, error) {
	parts := strings.SplitN(strings.TrimPrefix(version, "v"), ".", 3)
	if len(parts) != 3 {
		return 0, 0, 0, errors.New("expected major.minor.patch")
	}
	values := [3]int{}
	for i, part := range parts {
		digits := strings.TrimRightFunc(part, func(r rune) bool { return r < '0' || r > '9' })
		if digits == "" {
			return 0, 0, 0, errors.New("version component is not numeric")
		}
		value, err := strconv.Atoi(digits)
		if err != nil {
			return 0, 0, 0, err
		}
		values[i] = value
	}
	return values[0], values[1], values[2], nil
}

func versionLess(aMajor, aMinor, aPatch, bMajor, bMinor, bPatch int) bool {
	if aMajor != bMajor {
		return aMajor < bMajor
	}
	if aMinor != bMinor {
		return aMinor < bMinor
	}
	return aPatch < bPatch
}

func claudeHookArgs(p protectPaths) []string {
	args := []string{"hook", "-policy", p.policy, "-agent-id", managedAgent}
	for _, path := range []string{p.config, p.backup, p.state, filepath.Dir(p.audit)} {
		args = append(args, "-protect-path", path)
	}
	// The same control plane, read-protected. Writing the guard's policy is
	// the classic escalation; READING it tells the agent exactly which shapes
	// the guard does not catch, and an agent that cannot write ~/.ssh can
	// still read it into its context. The flag is spelled out here rather
	// than implied by -protect-self, so what is read-protected stays visible
	// to the operator in the generated settings entry.
	for _, path := range []string{p.policy, p.state, p.backup, filepath.Dir(p.audit)} {
		args = append(args, "-protect-read-path", path)
	}
	// Credential directories belong on the floor, not only in the policy. A
	// policy rule is judged by the policy engine, which the hook lets through
	// when the engine itself fails for a read tool; an operator floor denies
	// before any policy runs. Reviewers asked for this specifically: a deny the
	// agent can defeat by breaking the guard is not a credential boundary.
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		for _, sub := range []string{".ssh", ".aws", ".gnupg", ".config/gh"} {
			args = append(args, "-protect-read-path", filepath.Join(home, sub))
		}
	}
	return append(args, "-protect-self", "-fail-closed-tools", "bash,powershell,write,edit,notebookedit", "-fail-closed-groups", "shell,filesystem_writes,network_egress", "-audit-log", p.audit)
}

func validPolicyFile(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	policy, err := policyload.Load(path)
	return err == nil && engine.ValidatePolicy(&policy) == nil
}

func claudeHookHandler(p protectPaths) map[string]any {
	return map[string]any{
		"type":    "command",
		"command": p.tg,
		"args":    claudeHookArgs(p),
		"timeout": 10,
	}
}

func readJSONConfig(path string) ([]byte, bool, map[string]any, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, map[string]any{}, nil
	}
	if err != nil {
		return nil, false, nil, err
	}
	var root map[string]any
	if len(strings.TrimSpace(string(raw))) == 0 {
		root = map[string]any{}
	} else if err := json.Unmarshal(raw, &root); err != nil {
		return nil, true, nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return raw, true, root, nil
}

func mergeClaudeHook(root map[string]any, handler map[string]any) (map[string]any, bool, error) {
	copyRoot, err := cloneMap(root)
	if err != nil {
		return nil, false, err
	}
	cleaned, found, err := removeManagedClaudeHooks(copyRoot)
	if err != nil {
		return nil, false, err
	}
	hooks, err := objectChild(cleaned, "hooks")
	if err != nil {
		return nil, false, err
	}
	pre, err := arrayChild(hooks, "PreToolUse")
	if err != nil {
		return nil, false, err
	}
	entry := map[string]any{"matcher": "", "hooks": []any{handler}}
	hooks["PreToolUse"] = append(pre, entry)
	if found {
		before, _ := json.Marshal(root)
		after, _ := json.Marshal(cleaned)
		return cleaned, string(before) != string(after), nil
	}
	return cleaned, true, nil
}

func removeManagedClaudeHooks(root map[string]any) (map[string]any, bool, error) {
	hooksValue, ok := root["hooks"]
	if !ok {
		return root, false, nil
	}
	hooks, ok := hooksValue.(map[string]any)
	if !ok {
		return nil, false, errors.New("Claude settings field hooks must be an object")
	}
	preValue, ok := hooks["PreToolUse"]
	if !ok {
		return root, false, nil
	}
	pre, ok := preValue.([]any)
	if !ok {
		return nil, false, errors.New("Claude settings hooks.PreToolUse must be an array")
	}
	var groups []any
	found := false
	for _, item := range pre {
		group, ok := item.(map[string]any)
		if !ok {
			groups = append(groups, item)
			continue
		}
		nested, ok := group["hooks"].([]any)
		if !ok {
			groups = append(groups, item)
			continue
		}
		kept := make([]any, 0, len(nested))
		for _, hookValue := range nested {
			hook, ok := hookValue.(map[string]any)
			if ok && isManagedClaudeHook(hook) {
				found = true
				continue
			}
			kept = append(kept, hookValue)
		}
		if len(kept) > 0 {
			group["hooks"] = kept
			groups = append(groups, group)
		}
	}
	hooks["PreToolUse"] = groups
	return root, found, nil
}

func isManagedClaudeHook(hook map[string]any) bool {
	command, _ := hook["command"].(string)
	// Legacy shell-form entry used before protection-state v2. Keep recognizing
	// it so a re-protect or unprotect migrates/removes it without duplication.
	if strings.Contains(command, "-agent-id "+managedAgent) {
		return true
	}
	argsValue, ok := hook["args"].([]any)
	if !ok {
		// Programmatically constructed handlers may carry []string before the
		// map is serialized and cloned through JSON.
		if args, stringsOK := hook["args"].([]string); stringsOK {
			return containsManagedAgentArgs(args)
		}
		return false
	}
	args := make([]string, 0, len(argsValue))
	for _, value := range argsValue {
		arg, ok := value.(string)
		if !ok {
			return false
		}
		args = append(args, arg)
	}
	return containsManagedAgentArgs(args)
}

func containsManagedAgentArgs(args []string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-agent-id" && args[i+1] == managedAgent {
			return true
		}
	}
	return false
}

func hasManagedClaudeHook(root map[string]any) bool {
	cloned, err := cloneMap(root)
	if err != nil {
		return false
	}
	_, found, err := removeManagedClaudeHooks(cloned)
	return err == nil && found
}

func objectChild(parent map[string]any, key string) (map[string]any, error) {
	value, ok := parent[key]
	if !ok {
		child := map[string]any{}
		parent[key] = child
		return child, nil
	}
	child, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("Claude settings field %s must be an object", key)
	}
	return child, nil
}

func arrayChild(parent map[string]any, key string) ([]any, error) {
	value, ok := parent[key]
	if !ok {
		return []any{}, nil
	}
	array, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("Claude settings field %s must be an array", key)
	}
	return array, nil
}

func cloneMap(value map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var result map[string]any
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, err
	}
	return result, nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tool-guard-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func writeIfAbsent(path string, data []byte, mode os.FileMode) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return atomicWrite(path, data, mode)
}

func loadProtectState(path string) (protectState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return protectState{}, err
	}
	var state protectState
	if err := json.Unmarshal(raw, &state); err != nil {
		return protectState{}, err
	}
	if (state.Version != 1 && state.Version != 2) || state.Target != claudeTarget {
		return protectState{}, errors.New("unsupported protection state")
	}
	return state, nil
}

func digest(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func writePlan(stdout io.Writer, plan protectPlan) int {
	b, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return 1
	}
	fmt.Fprintln(stdout, string(b))
	return 0
}
