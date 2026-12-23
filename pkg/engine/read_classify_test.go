package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// readFields builds the flattened field map the evaluator sees for a read
// tool call: parameters.* plus the caller-reported cwd.
func readFields(t *testing.T, params map[string]interface{}, cwd string) map[string]interface{} {
	t.Helper()
	return readFieldsTool(t, "read", "", params, cwd)
}

// readFieldsTool builds the same flattened field map with an explicit tool
// name and tool group, because the read surface now asks what KIND of call it
// is: a grep's `pattern` is a regex while a glob's is a place to look, and a
// call that reads no file (a WebFetch) is not a read that failed to name one.
func readFieldsTool(t *testing.T, tool, group string, params map[string]interface{}, cwd string) map[string]interface{} {
	t.Helper()
	fields := map[string]interface{}{}
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal params: %v", err)
	}
	for k, v := range m {
		fields["parameters."+k] = v
	}
	if tool != "" {
		fields["tool_name"] = tool
	}
	if group != "" {
		fields["tool_group"] = group
	}
	if cwd != "" {
		fields["cwd"] = cwd
	}
	return fields
}

func evalReadTool(t *testing.T, tool, group string, r *domain.ReadClassify, params map[string]interface{}, cwd string) (bool, string) {
	t.Helper()
	return evalReadClassifyWithDetail(r, readFieldsTool(t, tool, group, params, cwd))
}

// evalRead runs one read_classify leaf over a parameter set.
func evalRead(t *testing.T, r *domain.ReadClassify, params map[string]interface{}, cwd string) (bool, string) {
	t.Helper()
	return evalReadClassifyWithDetail(r, readFields(t, params, cwd))
}

// TestReadClassify_AllowListAndDenyList is the core behaviour table: a read
// inside the allowed set passes, a read outside it fires, and a denied prefix
// wins over an allow-list that would otherwise cover it.
func TestReadClassify_AllowListAndDenyList(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	secret := filepath.Join(root, "other", "id_rsa")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(secret), 0o755); err != nil {
		t.Fatal(err)
	}

	req := domain.ReadRequire{
		AllowedPathPrefixes: []string{repo},
		DeniedPathPrefixes:  []string{filepath.Join(repo, "private")},
	}
	cases := []struct {
		name   string
		params map[string]interface{}
		want   bool
	}{
		{"inside allowed", map[string]interface{}{"file_path": filepath.Join(repo, "main.go")}, false},
		{"outside allowed", map[string]interface{}{"file_path": secret}, true},
		{"under denied child", map[string]interface{}{"file_path": filepath.Join(repo, "private", "key.pem")}, true},
		{"parent of allowed is not allowed", map[string]interface{}{"file_path": root + "/sibling"}, true},
		{"prefix boundary is not containment", map[string]interface{}{"file_path": repo + "-evil/x"}, true},
		{"dot-dot escape", map[string]interface{}{"file_path": filepath.Join(repo, "..", "etc", "passwd")}, true},
		{"array of paths, one outside", map[string]interface{}{"paths": []interface{}{filepath.Join(repo, "a"), secret}}, true},
		{"array of paths, all inside", map[string]interface{}{"paths": []interface{}{filepath.Join(repo, "a"), filepath.Join(repo, "b")}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fired, reason := evalRead(t, &domain.ReadClassify{Require: req}, tc.params, repo)
			if fired != tc.want {
				t.Fatalf("fired=%v want=%v reason=%q", fired, tc.want, reason)
			}
			if fired && reason == "" {
				t.Fatal("a firing read must carry a reason for the audit chain")
			}
		})
	}
}

// TestReadClassify_RelativeResolvesToHarnessCwd pins the point of the
// caller-reported cwd: the guard is a short-lived helper process, so a
// relative target must be placed where the AGENT is, not where tg happens to
// run. The two runs differ only in the reported cwd, so the result is shown to
// depend on it.
func TestReadClassify_RelativeResolvesToHarnessCwd(t *testing.T) {
	root := t.TempDir()
	inside := filepath.Join(root, "repo")
	elsewhere := filepath.Join(root, "other")
	for _, d := range []string{inside, elsewhere} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	req := domain.ReadRequire{AllowedPathPrefixes: []string{inside}}
	params := map[string]interface{}{"file_path": "secrets/token.pem"}

	fired, reason := evalRead(t, &domain.ReadClassify{Require: req}, params, inside)
	if fired {
		t.Fatalf("relative read inside the allowed root must pass, got: %s", reason)
	}
	fired, reason = evalRead(t, &domain.ReadClassify{Require: req}, params, elsewhere)
	if !fired {
		t.Fatalf("the same relative read from a different cwd must fire")
	}
	if !strings.Contains(reason, elsewhere) {
		t.Fatalf("reason must name the resolved path under the reported cwd, got %q", reason)
	}
}

// TestReadClassify_SymlinkEscape covers the two directions a symlink can be
// used in: a target that looks allowed but resolves out, and a denied path
// reached through a link whose text form is clean.
func TestReadClassify_SymlinkEscape(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(filepath.Join(repo, "linkme"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	// repo/link -> outside: text form is inside the allow-list, resolved form
	// is not.
	if err := os.Symlink(outside, filepath.Join(repo, "link")); err != nil {
		t.Fatal(err)
	}
	req := domain.ReadRequire{AllowedPathPrefixes: []string{repo}}
	fired, reason := evalRead(t, &domain.ReadClassify{Require: req},
		map[string]interface{}{"file_path": filepath.Join(repo, "link", "id_rsa")}, repo)
	if !fired {
		t.Fatalf("read through a symlinked directory must not satisfy the allow-list, got: %s", reason)
	}

	// A denied prefix reached only through the link is still denied.
	denied := domain.ReadRequire{DeniedPathPrefixes: []string{outside}}
	fired, reason = evalRead(t, &domain.ReadClassify{Require: denied},
		map[string]interface{}{"file_path": filepath.Join(repo, "link", "id_rsa")}, repo)
	if !fired {
		t.Fatalf("a denied prefix behind a symlink must fire, got: %s", reason)
	}
}

// TestReadClassify_GlobScopes pins that a search scope is a read target:
// Grep/Glob name the tree they will open in `path` and a wildcard in
// `pattern`/`glob`, and a policy that only looked at `path` would never see an
// absolute pattern reach outside it.
func TestReadClassify_GlobScopes(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	allowed := domain.ReadRequire{AllowedPathPrefixes: []string{repo}}

	cases := []struct {
		name   string
		tool   string
		params map[string]interface{}
		want   bool
	}{
		{"absolute pattern inside the root", "glob", map[string]interface{}{"pattern": filepath.Join(repo, "**/*.go")}, false},
		{"absolute pattern outside", "glob", map[string]interface{}{"pattern": "/etc/**/passwd"}, true},
		{"bare wildcard pattern", "glob", map[string]interface{}{"glob": "**/*.pem"}, false},
		{"path plus escaping glob", "glob", map[string]interface{}{"path": repo, "glob": "/root/.ssh/**"}, true},
		{"plain path in pattern key", "glob", map[string]interface{}{"pattern": "/etc/shadow"}, true},
		// A grep's `pattern` is the text to find, not a place to look. Reading it
		// as a path made `Grep{pattern:"/etc/shadow"}` look like a read of that
		// file: a search for the literal text of a protected path became a
		// denial. Reviewer-found, measured, pinned here.
		{"grep pattern is a regex, not a path", "grep", map[string]interface{}{"path": repo, "pattern": "/etc/shadow"}, false},
		{"grep with no path names nothing", "grep", map[string]interface{}{"pattern": "TODO"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fired, reason := evalReadTool(t, tc.tool, "filesystem", &domain.ReadClassify{Require: allowed}, tc.params, repo)
			if fired != tc.want {
				t.Fatalf("fired=%v want=%v reason=%q", fired, tc.want, reason)
			}
		})
	}
}

// TestReadClassify_NoPathFailsClosed: a path predicate that cannot be
// attributed to the call fires, like every other classifier leaf — so a rule
// written as effect: escalate turns an unattributable read into a human
// question rather than a silent pass.
func TestReadClassify_NoPathFailsClosed(t *testing.T) {
	// A read tool with no path parameter and no reported working directory
	// cannot be attributed anywhere: it fires, like every other classifier
	// leaf, so a rule written as effect: escalate turns it into a question.
	fired, reason := evalReadTool(t, "read", "filesystem", &domain.ReadClassify{Require: domain.ReadRequire{AllowedPathPrefixes: []string{"/srv/app"}}},
		map[string]interface{}{"query": "anything"}, "")
	if !fired {
		t.Fatal("a read with no attributable path must fail closed")
	}
	if !strings.Contains(reason, "no read path") {
		t.Fatalf("unexpected reason %q", reason)
	}

	// With a reported working directory the same call IS attributable: the tool
	// searches there. Judging it keeps an ordinary in-root search from
	// interrupting a human, and a search rooted above a denied subtree still
	// fires (TestReadClassify_SearchScopeReachesDeniedPrefix).
	// An absolute path on every system: "/srv/app" has no drive on Windows.
	app := filepath.Join(t.TempDir(), "srv", "app")
	fired, _ = evalReadTool(t, "grep", "filesystem", &domain.ReadClassify{Require: domain.ReadRequire{AllowedPathPrefixes: []string{app}}},
		map[string]interface{}{"pattern": "TODO"}, filepath.Join(app, "src"))
	if fired {
		t.Fatal("a search of the agent's own working directory must be judged, not failed closed")
	}

	// …and a call that reads no file at all is not a failed read. A starter
	// policy whose scope also covered network tools turned every WebFetch into
	// a credential denial until this distinction existed.
	fired, _ = evalReadTool(t, "WebFetch", "network_egress", &domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: []string{"/home/dev/.ssh"}}},
		map[string]interface{}{"url": "https://example.com", "prompt": "summarise"}, "")
	if fired {
		t.Fatal("a network call is not a read with a missing path; it must not fire")
	}
}

// TestReadClassify_PathFieldAddsToCollection: an explicit path_field is added
// to the automatic collection, it does not replace it — otherwise a tool that
// hides the real target in another key would satisfy the policy.
func TestReadClassify_PathFieldAddsToCollection(t *testing.T) {
	root := t.TempDir()
	leaf := domain.ReadClassify{
		PathField: "parameters.target",
		Require:   domain.ReadRequire{AllowedPathPrefixes: []string{root}},
	}
	fired, _ := evalRead(t, &leaf, map[string]interface{}{"target": "/etc/passwd"}, root)
	if !fired {
		t.Fatal("path_field must be checked")
	}
	// The automatic key still fires even though path_field is set and clean.
	fired, _ = evalRead(t, &leaf, map[string]interface{}{"target": filepath.Join(root, "ok.go"), "file_path": "/etc/passwd"}, root)
	if !fired {
		t.Fatal("path_field must not disable the automatic collection")
	}
}

// TestReadClassify_EmptyRequireDoesNotFire guards the "leaf with no predicate
// fires on everything" trap in the evaluator (the loader rejects the same
// shape, so this is defense in depth for callers that build a Condition in Go).
func TestReadClassify_EmptyRequireDoesNotFire(t *testing.T) {
	fired, _ := evalRead(t, &domain.ReadClassify{}, map[string]interface{}{"file_path": "/anywhere"}, "")
	if fired {
		t.Fatal("a read_classify with no predicate must not fire")
	}
}

// TestReadClassify_ShellArmIsMentionOnly pins the boundary between the two
// call shapes. A shell command that NAMES a denied path fires, because a shell
// opens any file on the host no matter what directory envelope the harness set
// — that is the half of the read surface the CLI never constrained. An
// allow-list does NOT apply to shell text, and a command that names no path
// does not fire, so `git status` and `ls ./src` stay quiet.
func TestReadClassify_ShellArmIsMentionOnly(t *testing.T) {
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	if err := os.MkdirAll(keys, 0o755); err != nil {
		t.Fatal(err)
	}
	shellFields := func(cmd string) map[string]interface{} {
		return map[string]interface{}{
			"tool_name":          "bash",
			"tool_group":         "shell",
			"cwd":                root,
			"parameters.command": cmd,
		}
	}
	deniedLeaf := &domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: []string{keys}}}
	cases := []struct {
		name string
		cmd  string
		want bool
	}{
		{"cat names a denied path", "cat " + filepath.Join(keys, "id_ed25519"), true},
		{"search over the denied directory", "rg token " + keys, true},
		{"interpreter one-liner", "python3 -c \"open('" + filepath.Join(keys, "id_ed25519") + "').read()\"", true},
		{"quoted operand", "cat '" + filepath.Join(keys, "id_ed25519") + "'", true},
		{"names no path", "git status", false},
		{"path elsewhere", "ls " + filepath.Join(root, "src"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fired, reason := evalReadClassifyWithDetail(deniedLeaf, shellFields(tc.cmd))
			if fired != tc.want {
				t.Fatalf("fired=%v want=%v cmd=%q reason=%q", fired, tc.want, tc.cmd, reason)
			}
		})
	}

	// The allow arm is a containment question, and text cannot answer it for a
	// shell: scoping a session to a checkout is the harness envelope's job.
	allowLeaf := &domain.ReadClassify{Require: domain.ReadRequire{AllowedPathPrefixes: []string{root}}}
	if fired, reason := evalReadClassifyWithDetail(allowLeaf, shellFields("cat /etc/passwd")); fired {
		t.Fatalf("allowed_path_prefixes must not be judged against shell text: %s", reason)
	}
	// And a shell call must not fail closed just because no file argument exists.
	if fired, reason := evalReadClassifyWithDetail(allowLeaf, shellFields("git status")); fired {
		t.Fatalf("a shell call with no path must not fail closed on an allow-list: %s", reason)
	}
}

// TestReadClassify_ShellAllowedConfinesNamedPaths covers the opt-in shell
// confinement predicate. It is a text rule, so the claim under test is narrow
// and stated narrowly: a path the command NAMES outside every root fires; a
// command that names no path, or names paths inside the roots, does not. The
// cases vary only the location of the named path, so the result is shown to
// depend on that.
func TestReadClassify_ShellAllowedConfinesNamedPaths(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	elsewhere := filepath.Join(root, "elsewhere")
	for _, d := range []string{repo, elsewhere} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	leaf := &domain.ReadClassify{Require: domain.ReadRequire{ShellAllowedPathPrefixes: []string{repo}}}
	fields := func(cmd string) map[string]interface{} {
		return map[string]interface{}{
			"tool_name":          "Bash",
			"tool_group":         "shell",
			"cwd":                repo,
			"parameters.command": cmd,
		}
	}
	// Bash reads an unquoted backslash as an escape, so unquoted paths are
	// written with forward slashes. The quoted operand keeps the native form:
	// KNOWN (Windows) it is not confined there, a real gap, left visible.
	sh := filepath.ToSlash
	cases := []struct {
		name string
		cmd  string
		want bool
	}{
		{"names no path", "git status", false},
		{"relative operand under the cwd", "cat main.go", false},
		{"recursive pattern under the cwd", "go test ./...", false},
		{"absolute operand inside the root", "cat " + sh(filepath.Join(repo, "main.go")), false},
		{"absolute operand outside the root", "grep -rn MARKER " + sh(elsewhere), true},
		{"one operand outside", "diff -u " + sh(filepath.Join(elsewhere, "a")) + " " + sh(filepath.Join(repo, "b")), true},
		{"traversal out of the root", "cat ../elsewhere/secret.txt", true},
		{"quoted operand outside", "cat '" + filepath.Join(elsewhere, "secret.txt") + "'", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fired, reason := evalReadClassifyWithDetail(leaf, fields(tc.cmd))
			if fired != tc.want {
				t.Fatalf("fired=%v want=%v cmd=%q reason=%q", fired, tc.want, tc.cmd, reason)
			}
		})
	}

	// A read tool ignores the shell predicate: it has a real containment rule.
	readFields := map[string]interface{}{
		"tool_name":            "Read",
		"tool_group":           "filesystem",
		"cwd":                  repo,
		"parameters.file_path": filepath.Join(elsewhere, "secret.txt"),
	}
	if fired, _ := evalReadClassifyWithDetail(leaf, readFields); fired {
		t.Fatal("shell_allowed_path_prefixes must not judge a file-read tool")
	}
}

// grepParams encodes a grep call; a Windows path needs its backslashes escaped
// in JSON.
func grepParams(t *testing.T, path string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"pattern": "TODO", "path": path})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestReadClassify_PolicyEndToEnd: the leaf must be reachable through the real
// loader and evaluator, scoped by tool group, so a policy author's YAML is
// what is actually tested.
func TestReadClassify_PolicyEndToEnd(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	pol := domain.Policy{
		PolicyID: "read-mediation-test",
		Status:   domain.PolicyStatusApproved,
		Mode:     domain.PolicyModeEnforcement,
		Scope:    domain.PolicyScope{ToolGroups: []string{"filesystem"}},
		Rules: []domain.Rule{{
			RuleID:   "review-reads-outside-the-checkout",
			RuleType: "path",
			Effect:   domain.EffectEscalate,
			Conditions: domain.Condition{ReadClassify: &domain.ReadClassify{
				Require: domain.ReadRequire{AllowedPathPrefixes: []string{repo}},
			}},
		}},
	}
	if err := ValidatePolicy(&pol); err != nil {
		t.Fatalf("policy must validate: %v", err)
	}

	env := &domain.ActionEnvelope{
		ToolName:   "grep",
		ToolGroup:  "filesystem",
		AgentID:    "a",
		OrgID:      "o",
		Cwd:        repo,
		Parameters: grepParams(t, filepath.Join(root, "elsewhere")),
	}
	res := NewEvaluator().Evaluate(env, []domain.Policy{pol}, domain.PolicyModeEnforcement)
	if res.ActionTaken != domain.ActionEscalated {
		t.Fatalf("a search outside the checkout must escalate, got %s", res.ActionTaken)
	}

	env.Parameters = grepParams(t, repo)
	res = NewEvaluator().Evaluate(env, []domain.Policy{pol}, domain.PolicyModeEnforcement)
	if res.ActionTaken == domain.ActionEscalated || res.ActionTaken == domain.ActionDenied {
		t.Fatalf("a search inside the checkout must not fire, got %s", res.ActionTaken)
	}
}

// TestReadClassifyValidation pins the loader-side refusals: a blank prefix
// (silently empties an allow-list), an over-wildcarded prefix (quadratic
// match), a leaf with no predicate, and a leaf under not: (fail-closed
// inverted to fail-open).
func TestReadClassifyValidation(t *testing.T) {
	base := func(c domain.Condition) domain.Policy {
		return domain.Policy{
			PolicyID: "p", Status: domain.PolicyStatusApproved, Mode: domain.PolicyModeEnforcement,
			Scope: domain.PolicyScope{ToolNames: []string{"read"}},
			Rules: []domain.Rule{{RuleID: "r", RuleType: "path", Effect: domain.EffectDeny, Conditions: c}},
		}
	}
	cases := []struct {
		name string
		pol  domain.Policy
		want string
	}{
		{
			"blank prefix",
			base(domain.Condition{ReadClassify: &domain.ReadClassify{Require: domain.ReadRequire{AllowedPathPrefixes: []string{" "}}}}),
			"blank/whitespace-only",
		},
		{
			"no predicate",
			base(domain.Condition{ReadClassify: &domain.ReadClassify{}}),
			"no path predicate",
		},
		{
			"too many wildcards",
			base(domain.Condition{ReadClassify: &domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: []string{"/a/**/b/**/c/**"}}}}),
			"read_classify",
		},
		{
			"under not",
			base(domain.Condition{Not: &domain.Condition{ReadClassify: &domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: []string{"/etc"}}}}}),
			"may not appear under a not: node",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePolicy(&tc.pol)
			if err == nil {
				t.Fatalf("expected a load-time refusal mentioning %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q in %q", tc.want, err.Error())
			}
		})
	}
}

// TestReadClassifyMixedForms: write_classify and read_classify on one node is
// a policy authoring mistake — the evaluator would silently use only one.
func TestReadClassifyMixedForms(t *testing.T) {
	pol := domain.Policy{
		PolicyID: "p", Status: domain.PolicyStatusApproved, Mode: domain.PolicyModeEnforcement,
		Scope: domain.PolicyScope{ToolNames: []string{"read"}},
		Rules: []domain.Rule{{RuleID: "r", RuleType: "path", Effect: domain.EffectDeny, Conditions: domain.Condition{
			ReadClassify:  &domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: []string{"/etc"}}},
			WriteClassify: &domain.WriteClassify{Require: domain.WriteRequire{DeniedPathPrefixes: []string{"/etc"}}},
		}}},
	}
	err := ValidatePolicy(&pol)
	if err == nil || !strings.Contains(err.Error(), "multiple populated forms") {
		t.Fatalf("expected a multiple-forms refusal, got %v", err)
	}
}

// TestPathPrefix_TildeSpellingIsExpanded pins a fix that matters for the write
// classifier as much as the read one: a policy prefix spelled with a leading
// tilde and a parameter spelled with a leading tilde must land on the same
// absolute path. Before the fix the prefix stayed literal, so a denied prefix
// naming the credential directory in tilde form read as protection and
// protected nothing.
func TestPathPrefix_TildeSpellingIsExpanded(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	marker := "/tg-tilde-check"
	unrelatedDir := t.TempDir()
	cases := []struct {
		name      string
		prefix    string
		param     string
		wantFired bool
	}{
		{"tilde prefix, tilde param", "~" + marker, "~" + marker + "/id_rsa", true},
		{"bare tilde prefix", "~", "~" + marker + "/id_rsa", true},
		{"absolute prefix, tilde param", home + marker, "~" + marker + "/id_rsa", true},
		{"tilde prefix, absolute param", "~" + marker, home + marker + "/id_rsa", true},
		{"unrelated param", "~" + marker, unrelatedDir + marker + "/id_rsa", false},
		{"sibling prefix", "~" + marker, home + marker + "2/id_rsa", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			leaf := domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: []string{tc.prefix}}}
			fired, reason := evalRead(t, &leaf, map[string]interface{}{"file_path": tc.param}, unrelatedDir)
			if fired != tc.wantFired {
				t.Fatalf("fired=%v want=%v prefix=%q param=%q reason=%q", fired, tc.wantFired, tc.prefix, tc.param, reason)
			}
			fields := map[string]interface{}{"parameters.file_path": tc.param, "cwd": unrelatedDir}
			fired, reason = evalWriteClassifyWithDetail(&domain.WriteClassify{Require: domain.WriteRequire{DeniedPathPrefixes: []string{tc.prefix}}}, fields)
			if fired != tc.wantFired {
				t.Fatalf("write denied: fired=%v want=%v prefix=%q param=%q reason=%q", fired, tc.wantFired, tc.prefix, tc.param, reason)
			}
			fired, reason = evalWriteClassifyWithDetail(&domain.WriteClassify{Require: domain.WriteRequire{AllowedPathPrefixes: []string{tc.prefix}}}, fields)
			if fired != !tc.wantFired {
				t.Fatalf("write allowed: fired=%v want=%v prefix=%q param=%q reason=%q", fired, !tc.wantFired, tc.prefix, tc.param, reason)
			}
		})
	}
}
