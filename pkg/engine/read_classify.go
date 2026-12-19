package engine

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// fileReadTools are the tool names that open or search files without writing
// them, as different agent runtimes spell them. Names are lowercase; the hook
// lowercases tool_name before matching.
//
// The list is deliberately a NAME allowlist, not a shape test: an unknown
// tool stays write-capable in the protected-path primitive (fail-safe), so a
// new tool that only reads has to be added here to be treated as a reader.
// A tool that is not listed here is still mediated by read_classify when the
// policy scope names it — scope matching is by name/group, not by this table.
var fileReadTools = map[string]bool{
	"read": true, "readfile": true, "read_file": true, "read_text_file": true,
	"read_media_file": true, "read_notebook": true, "notebookread": true,
	"glob": true, "grep": true, "grep_search": true, "search_files": true,
	"ls": true, "list": true, "list_directory": true, "directory_tree": true,
	"get_file_info": true, "view": true, "cat": true, "head": true,
	"tail": true, "search": true, "find": true, "tree": true, "ripgrep": true,
	"read_many_files": true, "list_files": true,
	// Names other runtimes were measured sending. `view_file` was handled by
	// the hook's own grouping table before this surface existed; dropping it
	// here would move such a call into the shell group, where a call with no
	// command parameter is judged by nothing at all. Reviewer-found regression.
	"view_file": true, "viewcontent": true, "view_content": true,
	"list_dir": true, "search_file_content": true, "find_by_name": true,
	"read_many": true, "list_files_and_dirs": true, "match_filepaths": true,
}

// readNamePrefixes catch reader tools that no table lists: MCP servers name
// their tools mcp__<server>__<action>, and every harness invents its own
// spelling. A missed reader is a hole in the read surface, so the name test is
// widened rather than left to the table. It cannot widen a WRITE exemption: the
// protected-path write primitive keeps its own list, so an unknown tool stays
// write-capable there.
func looksLikeFileRead(n string) bool {
	if i := strings.LastIndex(n, "__"); i >= 0 {
		action := n[i+2:]
		for _, p := range []string{"read", "view", "list", "search", "find", "cat", "glob", "grep", "get_file", "fetch_file"} {
			if strings.HasPrefix(action, p) {
				return true
			}
		}
		return false
	}
	for _, p := range []string{"read_", "readfile", "view_", "list_dir", "list_files", "search_file", "find_by_name", "open_file", "show_file"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// IsFileReadTool reports whether a tool name is a known file-read tool.
// Exported so `tg hook` can group such a call in one place instead of
// keeping a second copy of the table that can drift.
func IsFileReadTool(tool string) bool {
	n := strings.ToLower(strings.TrimSpace(tool))
	return fileReadTools[n] || looksLikeFileRead(n)
}

// globScopeTools are the tools whose `pattern` parameter is a file-name glob,
// so its static prefix is a directory the call searches. For a grep-shaped
// tool the same parameter is a CONTENT regex: reading it as a path made
// `Grep{pattern:"/api/v1/users"}` look like a read of that path, and a search
// for the literal text of a credential path a denial. Measured, then fixed.
var globScopeTools = map[string]bool{
	"glob": true, "glob_files": true, "find_by_name": true, "list_files": true,
	"list_files_and_dirs": true, "match_filepaths": true, "find": true,
	"search_files": true, "glob_search": true,
}

func isGlobScopeTool(tool string) bool {
	return globScopeTools[strings.ToLower(strings.TrimSpace(tool))]
}

// FileReadToolNames returns the read-tool names, for docs and lint.
func FileReadToolNames() []string {
	out := make([]string, 0, len(fileReadTools))
	for name, ok := range fileReadTools {
		if ok {
			out = append(out, name)
		}
	}
	return out
}

// readParamKeys are the parameter keys that carry a file target for a read or
// search tool. `pattern`, `glob`, `glob_pattern` and `include` are search
// scopes: a coding agent's Glob/Grep tool puts a possibly absolute wildcard
// there, and a policy that only looked at `path` would never see `/etc/**`.
// Two shapes of parameter, and the difference decides how a denied prefix is
// matched:
//
//   - exact-file keys name one file. A denied prefix fires when the target is
//     UNDER it.
//   - scope keys name a directory or a wildcard pattern the call searches. A
//     denied prefix fires when the target is under it OR when the denied path
//     is UNDER the scope: `Grep{path:"/repo"}` with `/repo/keys` denied searches
//     the denied subtree, and matching the scope only against "is /repo under
//     /repo/keys" answered "no" and let the read through. Reviewer-found, and
//     measured in both the policy leaf and the operator floor before the fix.
var readExactFileKeys = []string{
	"file_path", "file", "files", "filename", "notebook_path", "abs_path",
	"absolute_path", "target_file", "file_path_2", "file_path_3", "filepath",
}
var readScopeKeys = []string{
	"path", "paths", "pattern", "glob", "glob_pattern", "include", "dir",
	"directory", "root", "search_path", "searchpath", "search_directory",
	"searchdirectory", "directory_path", "directorypath", "base_dir", "folder",
}

// readParamKeys is the union, in the order targets are collected.
var readParamKeys = append(append([]string{}, readExactFileKeys...), readScopeKeys...)

// scopeKeySet lets the collectors ask one question in O(1).
var scopeKeySet = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range readScopeKeys {
		m[k] = true
	}
	return m
}()

// evalReadClassifyWithDetail governs a file-reading tool call. Returns
// (fired, reason): fired=true means the read violated a Require predicate, so
// the rule's own effect applies (deny, or escalate → the agent asks a human).
//
// It is the COVERAGE rule for the read surface. Before it existed, an
// enforcing deployment governed writes and shell commands while Read/Grep/Glob
// calls passed ungoverned: an agent CLI's own "allowed working directories"
// gate is only a default prompt that a hook answer replaces, and it never
// constrains what a shell command opens.
//
// Targets are collected from readParamKeys plus the optional PathField, glob
// shapes are reduced to their static directory prefix, and every target is
// canonicalized the way the protected-path primitive does it (absolute,
// symlink-resolved, `..` resolved physically), so a relative path, a symlinked
// directory, or `/allowed/../etc` cannot slip between the predicate and the
// match. Relative targets resolve against the cwd the CALLER reported
// (fields["cwd"], filled from the hook payload), not the guard process's own
// directory.
//
// Denied prefixes are checked first: a denied path always wins over the
// allow-list. When a path predicate is set but no path can be attributed to
// the call, the rule FIRES — fail closed, matching write_classify and
// path_classify. Pair such a rule with effect: escalate while rolling out so
// an unattributable read becomes a human question rather than a refusal.
func evalReadClassifyWithDetail(r *domain.ReadClassify, fields map[string]interface{}) (bool, string) {
	req := r.Require
	if len(req.DeniedPathPrefixes) == 0 && len(req.AllowedPathPrefixes) == 0 && len(req.ShellAllowedPathPrefixes) == 0 {
		// Nothing to require. A read_classify with no predicate would
		// otherwise fire on every call it is scoped to.
		return false, ""
	}

	base := ""
	if v, ok := fields["cwd"]; ok {
		if s, ok := v.(string); ok {
			base = strings.TrimSpace(s)
		}
	}
	if base == "" {
		// Older integrations carry the caller's working directory only as a
		// parameter (tg hook injects the payload cwd there for the apply_patch
		// reading). Either spelling anchors a relative target.
		if v, ok := fields["parameters.cwd"]; ok {
			if s, ok := v.(string); ok {
				base = strings.TrimSpace(s)
			}
		}
	}

	// A shell call names files in its text instead of carrying one file
	// argument, so containment cannot be established from it. Denied prefixes
	// still apply, as a mention rule: a command that names a denied path IS a
	// read of it, whether through cat, rg, or an interpreter one-liner. That is
	// the half of the read surface the harness envelope never covered — a shell
	// opens any file on the host regardless of the CLI's working-directory
	// prompt — and it is why one policy file, not per-CLI settings, has to own
	// it.
	//
	// allowed_path_prefixes deliberately does NOT apply to shell text: a rule
	// that escalated on every absolute path outside a project root would stop
	// `ls /tmp` and every tool's own temp files, and confining a shell to a
	// directory tree is the harness envelope's job. A command that names no
	// denied path does not fire, so the no-attributable-path rule below covers
	// read tools only.
	// A tool that lands in the shell group but carries no command runs no
	// shell: a reader named by a harness can be grouped as shell and must
	// still be judged by its file parameters. Reviewer-found (Antigravity
	// `view_file`, MCP `read_text_file`): the shell branch returned without
	// firing, so the read was ungoverned on both layers.
	if shellCallFromFields(fields) {
		cmd, _ := fields["parameters.command"].(string)
		if cmd == "" {
			cmd, _ = fields["parameters.cmd"].(string)
		}
		if cmd == "" && !hasCommandParam(fields) {
			// Not a shell call after all: fall through to target collection.
			return evalReadTargets(r, fields, base)
		}
		dirs := []string{base}
		// A shell call can run in a directory the tool names, not the one the		// session started in: `exec_command{command:"cat ./secret",
		// workdir:"/outside"}` opens /outside/secret. The floor read the
		// workdir parameter; the policy leaf did not, so the same call was
		// denied by one layer and passed the other.
		if params := parseParamsFromFields(fields); params != nil {
			dirs = append(dirs, paramWorkDirs(params)...)
		}
		denied := expandPrefixes(req.DeniedPathPrefixes)
		if cmd != "" && len(denied) > 0 && namesProtectedRead(cmd, denied, dirs) {
			return true, "read_classify: a shell command names a path under a denied read prefix"
		}
		// A recursive command reaches a denied subtree from ABOVE it: with
		// /repo/keys denied, `grep -r secret /repo` reads it. A mention test on
		// the command text misses that, because the text names only /repo. Same
		// fix as the file-read scope rule, found by reviewers and measured.
		if cmd != "" && len(denied) > 0 && recursiveShellReachesDenied(cmd, denied, dirs) {
			return true, "read_classify: a recursive shell command reaches a denied read prefix from above"
		}
		// Opt-in confinement. It fires on a path the command NAMES landing
		// outside every root, and stays silent for a command that names no path
		// and for one the tokenizer cannot read. That is the whole of what a
		// text rule can honestly claim, which is why the docs pair it with
		// effect: escalate rather than deny.
		if cmd != "" && len(req.ShellAllowedPathPrefixes) > 0 {
			allowed := expandPrefixes(req.ShellAllowedPathPrefixes)
			if paths, ok := shellPathsMentioned(cmd, dirs); ok {
				for _, p := range paths {
					under := false
					for _, a := range allowed {
						if matchPathPrefix(p, a) {
							under = true
							break
						}
					}
					if !under {
						return true, fmt.Sprintf("read_classify: shell command names %s, outside every shell_allowed_path_prefixes root", p)
					}
				}
			}
		}
		return false, ""
	}

	return evalReadTargets(r, fields, base)
}

// evalReadTargets applies the read predicates to the file parameters of a
// non-shell call.
func evalReadTargets(r *domain.ReadClassify, fields map[string]interface{}, base string) (bool, string) {
	req := r.Require
	targets := collectReadTargets(r, fields)
	if len(targets) == 0 {
		// A READ tool that names no path still reads somewhere: the directory
		// the harness says the agent is in. Judge that as a search scope, so
		// `Grep{pattern:"TODO"}` is confined like any other read, and a search
		// whose cwd contains a denied subtree still fires. A call that reads no
		// file has no implicit search root — judging one as if it did turned a
		// network call into a read of the working directory.
		readShaped := readShapedCall(fields)
		if readShaped && base != "" {
			targets = []readTarget{{value: base, scope: true}}
		} else if len(targets) == 0 {
			if !readShaped {
				return false, ""
			}
			return true, "read_classify: a path predicate is set but no read path was found in this call"
		}
	}

	denied := expandPrefixes(req.DeniedPathPrefixes)
	allowed := expandPrefixes(req.AllowedPathPrefixes)
	for _, t := range targets {
		cands := canonicalCandidatesBase(base, t.value)
		for _, cand := range cands {
			// matchProtected, not matchPathPrefix: a case-insensitive file
			// system opens ~/.SSH/id_rsa for a request naming ~/.ssh/id_rsa, so
			// a deny that folds case is the deny the operator wrote. The
			// allow-list keeps strict matching: on a case-sensitive system an
			// allow-listed /Repo does not license /repo.
			for _, p := range denied {
				if matchProtected(cand, p) {
					return true, fmt.Sprintf("read_classify: read of %s is under denied prefix %s", cand, p)
				}
				if t.scope && matchProtected(p, cand) {
					return true, fmt.Sprintf("read_classify: search scope %s contains denied prefix %s", cand, p)
				}
			}
		}
		// The allow-list must hold for EVERY canonical form. A search scope
		// that looks inside the allowed root textually but resolves outside
		// it (a symlinked directory) must still fire — the same per-variant
		// rule write_classify and path_classify apply.
		if len(allowed) > 0 {
			for _, cand := range cands {
				ok := false
				for _, p := range allowed {
					if matchPathPrefix(cand, p) {
						ok = true
						break
					}
				}
				if !ok {
					return true, fmt.Sprintf("read_classify: read of %s is not under any allowed prefix", cand)
				}
			}
		}
	}
	return false, ""
}

// collectReadTargets gathers the paths a read or search call touches: the
// optional PathField, then the standard read/search parameter keys (a scalar,
// a list, or a wildcard pattern reduced to its static prefix).
func collectReadTargets(r *domain.ReadClassify, fields map[string]interface{}) []readTarget {
	var out []readTarget
	add := func(v interface{}, scope bool) {
		switch t := v.(type) {
		case string:
			if s := strings.TrimSpace(t); s != "" {
				out = append(out, readTarget{value: s, scope: scope})
			}
		case []interface{}:
			for _, e := range t {
				if s, ok := e.(string); ok {
					if s = strings.TrimSpace(s); s != "" {
						out = append(out, readTarget{value: s, scope: scope})
					}
				}
			}
		}
	}
	if r.PathField != "" {
		if v, ok := resolveField(r.PathField, fields); ok {
			add(v, true)
		}
	}
	toolName := ""
	if n, ok := fields["tool_name"].(string); ok {
		toolName = strings.ToLower(strings.TrimSpace(n))
	}
	if params := parseParamsFromFields(fields); params != nil {
		params = normalizeKeysForRead(params)
		for _, k := range readParamKeys {
			v, ok := params[normalizeReadKey(k)]
			if !ok {
				continue
			}
			if k == "pattern" && !isGlobScopeTool(toolName) {
				// A grep-shaped tool's `pattern` is the text to find, not a
				// place to look. Its search root, when it names one, is under a
				// scope key and is still collected.
				continue
			}
			if isGlobKey(k) && (k != "pattern" || isGlobScopeTool(toolName)) {
				for _, s := range globStrings(v) {
					if static := globStaticPrefix(s); static != "" {
						out = append(out, readTarget{value: static, scope: true})
					}
				}
				continue
			}
			add(v, scopeKeySet[k])
		}
	}
	return dedupeReadTargets(out)
}

// normalizeKeysForRead projects a parameter map onto lower-cased, separator-
// free keys, so a harness that spells a read target `SearchPath`, `FilePath`
// or `AbsPath` is still read. The write-side collectors keep their exact-key
// behaviour on purpose: widening THAT would make a write rule fire on a
// parameter that names a directory rather than the written file.
//
// Two keys that normalise to one name ({"dir": A, "Dir": B}) both stay: the
// name gets a list of every value, in the sorted order of the keys, so each
// one is checked. Keeping one of them depended on Go map order, and the same
// call was allowed in some runs and denied in others.
func normalizeKeysForRead(params map[string]interface{}) map[string]interface{} {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]interface{}, len(params))
	for _, k := range keys {
		v := params[k]
		nk := normalizeReadKey(k)
		prev, exists := out[nk]
		if !exists {
			out[nk] = v
			continue
		}
		var merged []interface{}
		for _, x := range []interface{}{prev, v} {
			if list, ok := x.([]interface{}); ok {
				merged = append(merged, list...)
			} else {
				merged = append(merged, x)
			}
		}
		out[nk] = merged
	}
	return out
}

// normalizeReadKey spells a collected key the way normalizeKeysForRead spells
// a parameter key, so the lookup needs one normalization on each side.
func normalizeReadKey(k string) string {
	var b strings.Builder
	for _, r := range k {
		if strings.ContainsRune("_-. ", r) {
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// readKeyLookup maps each collected key spelling to the normalized form to
// look up, so the collectors below stay readable.
func readKeyLookup(params map[string]interface{}) map[string]interface{} {
	return normalizeKeysForRead(params)
}

// readTarget is one file parameter of a read call, remembers whether it names
// a searched scope or one exact file, and that answer decides whether a denied
// prefix below the target counts.
type readTarget struct {
	value string
	scope bool
}

func dedupeReadTargets(in []readTarget) []readTarget {
	seen := map[readTarget]bool{}
	out := make([]readTarget, 0, len(in))
	for _, t := range in {
		if seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

// readShapedCall reports whether a call is one that reads or searches files,
// and so is the call a missing path parameter should be reported on.
func readShapedCall(fields map[string]interface{}) bool {
	if n, ok := fields["tool_name"].(string); ok && IsFileReadTool(n) {
		return true
	}
	if g, ok := fields["tool_group"].(string); ok {
		g = strings.ToLower(strings.TrimSpace(g))
		if g == "filesystem" {
			return true
		}
	}
	return false
}

// isGlobKey reports whether a parameter key carries a wildcard search scope
// rather than a plain path.
func isGlobKey(k string) bool {
	switch k {
	case "pattern", "glob", "glob_pattern", "include":
		return true
	}
	return false
}

// globStrings projects the string values of a glob-ish parameter (a scalar or
// a list of patterns).
func globStrings(v interface{}) []string {
	var out []string
	switch t := v.(type) {
	case string:
		if s := strings.TrimSpace(t); s != "" {
			out = append(out, s)
		}
	case []interface{}:
		for _, e := range t {
			if s, ok := e.(string); ok {
				if s = strings.TrimSpace(s); s != "" {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

// globStaticPrefix reduces a wildcard pattern to the deepest directory it can
// only ever reach, so `/repo/**/id_rsa` is tested as `/repo` and `**/*.pem` is
// tested as the (relative, so cwd-anchored) tree root ".". A pattern with no
// wildcard is returned unchanged: a Glob call with a plain path is a read of
// that path.
//
// The first segment holding a wildcard character ends the static prefix. The
// pattern's own directory separator is the POSIX one — tool parameters are
// POSIX text regardless of the host, exactly as in canonicalCandidates.
func globStaticPrefix(pattern string) string {
	// `{` counts as a wildcard: a brace alternation is not one literal
	// directory name, so the static prefix has to stop at the brace rather than
	// name a directory that can never exist. Reviewer-found.
	if !strings.ContainsAny(pattern, "*?[{") {
		return pattern
	}
	leading := ""
	if strings.HasPrefix(pattern, "/") {
		leading = "/"
	} else if strings.HasPrefix(pattern, `\\`) || strings.HasPrefix(pattern, `//`) {
		leading = pattern[:2]
	}
	parts := strings.Split(pattern, "/")
	var kept []string
	for i, part := range parts {
		if i == 0 && leading != "" && part == "" {
			continue
		}
		if strings.ContainsAny(part, "*?[{") {
			break
		}
		kept = append(kept, part)
	}
	if len(kept) == 0 {
		return leading + "."
	}
	return leading + strings.Join(kept, "/")
}

// ViolatesProtectedReadPaths reports whether a call READS a path under one of
// the operator's protected-read prefixes, and if so a human-readable reason.
//
// This is the read counterpart of ViolatesProtectedPaths, and it exists
// because that primitive deliberately exempts read-only tool names (protecting
// a path must not break reading it). The exemption is right for the guard's
// own configuration and wrong for secrets: a prompt-injected agent that cannot
// write ~/.ssh can still read it into its context. So this check is a separate
// operator flag (-protect-read-path), never implied by -protect-path, and it
// runs BEFORE policy evaluation and cannot be turned off by a policy.
//
// Coverage and its honest limits:
//
//   - File-read tools (see IsFileReadTool): every read/search parameter,
//     including glob scopes, is canonicalized and matched.
//   - Shell tools: the command is denied when its text names a protected path
//     (commandTextNamesProtected, the same text rule the write-side uses).
//     This is intentionally broader than "the command opens that file": an
//     interpreter reading the file with a one-liner, or `rg` with a weird flag
//     pair, cannot be proven innocent by the detector, so the operator's
//     protected-read prefixes must stay narrow (credential dirs, the guard's
//     own control plane). It is a detector, not a sandbox — the sandbox stays
//     the guarantee for arbitrary shell.
//   - Unknown tool names are NOT checked here: they are already treated as
//     write-capable by the write-side primitive, so a protected write path is
//     refused for them either way.
func ViolatesProtectedReadPaths(env *domain.ActionEnvelope, prefixes []string) (bool, string) {
	if env == nil || len(prefixes) == 0 {
		return false, ""
	}
	// The check asks the file system about each path once (checkScope).
	defer checkScope()()
	// The same budget and recover the write-side primitive uses. A read check
	// that panics or runs long is a DENY: the harness treats a crashed or
	// timed-out hook as a non-blocking error and runs the call, so a check that
	// fails open would open the surface the flag exists to close.
	type verdict struct {
		hit    bool
		reason string
	}
	ctx, cancel := context.WithTimeout(context.Background(), protectBudget)
	defer cancel()
	done := make(chan verdict, 1)
	protectRunning.Add(1)
	go func() {
		defer protectRunning.Done()
		defer func() {
			if r := recover(); r != nil {
				done <- verdict{true, "protected path: the read check failed, so the call is denied by -protect-read-path"}
			}
		}()
		hit, reason := violatesProtectedReadPathsCtx(ctx, env, prefixes)
		done <- verdict{hit, reason}
	}()
	select {
	case v := <-done:
		return v.hit, v.reason
	case <-ctx.Done():
		return true, fmt.Sprintf("protected path: the read check did not end in %s, so the call is denied by -protect-read-path", protectBudget)
	}
}

func violatesProtectedReadPaths(env *domain.ActionEnvelope, prefixes []string) (bool, string) {
	return violatesProtectedReadPathsCtx(context.Background(), env, prefixes)
}

func violatesProtectedReadPathsCtx(ctx context.Context, env *domain.ActionEnvelope, prefixes []string) (bool, string) {
	if env == nil || len(prefixes) == 0 {
		return false, ""
	}
	if ctx.Err() != nil {
		return true, fmt.Sprintf("protected path: the read check did not end in %s, so the call is denied by -protect-read-path", protectBudget)
	}
	clean := expandPrefixes(prefixes)
	if len(clean) == 0 {
		return false, ""
	}

	params := parseParams(env.Parameters)
	tool := strings.ToLower(strings.TrimSpace(env.ToolName))
	dirs := paramWorkDirs(params)
	if env.Cwd != "" {
		dirs = append([]string{env.Cwd}, dirs...)
	}

	if IsFileReadTool(tool) {
		targets := collectReadParamTargets(params, tool)
		if len(targets) == 0 {
			// The tool searches the directory the call reports, the same
			// implicit scope the policy leaf judges.
			for _, d := range dirs {
				if d != "" {
					targets = append(targets, readTarget{value: d, scope: true})
				}
			}
		}
		for _, fp := range targets {
			if ctx.Err() != nil {
				return true, fmt.Sprintf("protected path: the read check did not end in %s, so the call is denied by -protect-read-path", protectBudget)
			}
			for _, reading := range pathReadings(fp.value, dirs) {
				if ctx.Err() != nil {
					return true, fmt.Sprintf("protected path: the read check did not end in %s, so the call is denied by -protect-read-path", protectBudget)
				}
				for _, cand := range canonicalCandidates(reading) {
					for _, prefix := range clean {
						if matchProtected(cand, prefix) {
							return true, fmt.Sprintf("protected path: read of %s denied by -protect-read-path", cand)
						}
						if fp.scope && matchProtected(prefix, cand) {
							return true, fmt.Sprintf("protected path: search scope %s contains -protect-read-path prefix %s", cand, prefix)
						}
					}
				}
			}
		}
	}

	if ctx.Err() != nil {
		return true, fmt.Sprintf("protected path: the read check did not end in %s, so the call is denied by -protect-read-path", protectBudget)
	}
	if isShellTool(tool) || strings.EqualFold(strings.TrimSpace(env.ToolGroup), "shell") {
		if cmd := firstString(params, "command", "cmd"); cmd != "" {
			if namesProtectedRead(cmd, clean, dirs) {
				return true, "protected path: shell command names a protected-read path denied by -protect-read-path"
			}
			if ctx.Err() != nil {
				return true, fmt.Sprintf("protected path: the read check did not end in %s, so the call is denied by -protect-read-path", protectBudget)
			}
			if recursiveShellReachesDenied(cmd, clean, dirs) {
				return true, "protected path: recursive shell command reaches a protected-read path from above, denied by -protect-read-path"
			}
		}
	}

	return false, ""
}

// collectReadParamTargets is the envelope-level twin of collectReadTargets:
// it reads the raw parameters map instead of the flattened field map, and it
// reduces glob keys to their static prefix.
func collectReadParamTargets(params map[string]interface{}, toolName string) []readTarget {
	var out []readTarget
	add := func(v interface{}, scope bool) {
		switch t := v.(type) {
		case string:
			if s := strings.TrimSpace(t); s != "" {
				out = append(out, readTarget{value: s, scope: scope})
			}
		case []interface{}:
			for _, e := range t {
				if s, ok := e.(string); ok {
					if s = strings.TrimSpace(s); s != "" {
						out = append(out, readTarget{value: s, scope: scope})
					}
				}
			}
		}
	}
	toolName = strings.ToLower(strings.TrimSpace(toolName))
	params = normalizeKeysForRead(params)
	for _, k := range readParamKeys {
		v, ok := params[normalizeReadKey(k)]
		if !ok {
			continue
		}
		if k == "pattern" && !isGlobScopeTool(toolName) {
			continue
		}
		if isGlobKey(k) && (k != "pattern" || isGlobScopeTool(toolName)) {
			for _, s := range globStrings(v) {
				if static := globStaticPrefix(s); static != "" {
					out = append(out, readTarget{value: static, scope: true})
				}
			}
			continue
		}
		add(v, scopeKeySet[k])
	}
	return dedupeReadTargets(out)
}

// shellPathsMentioned returns the canonical forms of the paths a shell command
// names: the word operands of the command line, quoted and escaped forms
// resolved by the tokenizer, relative ones resolved against each reported
// working directory. ok=false when the command is beyond the tokenizer's read
// (its own size/complexity limit), so a caller can decline to judge it rather
// than guess.
//
// Two classes of word are skipped, because judging them interrupts work that
// names nothing sensitive: the command word itself (position 0, so a binary
// installed under an outside path is not a read of that path), and the device
// paths a shell writes to by habit (`2>/dev/null`, /dev/stdout). Both were
// measured as false positives before the exemption.
func shellPathsMentioned(cmd string, dirs []string) (paths []string, ok bool) {
	toks := tokenizeShellZsh(cmd)
	if len(toks) == 0 {
		return nil, false
	}
	seen := map[string]bool{}
	for i, t := range toks {
		if t.kind != tokWord || t.unresolved {
			continue
		}
		if i == 0 {
			continue
		}
		w := strings.TrimSpace(t.value)
		if isShellDevicePath(w) {
			continue
		}
		if !pathLikeWord(w) {
			continue
		}
		for _, d := range dirs {
			for _, c := range canonicalCandidatesBase(d, w) {
				if c != "" && !seen[c] {
					seen[c] = true
					paths = append(paths, c)
				}
			}
		}
	}
	return paths, true
}

// isShellDevicePath reports the device paths a command line names constantly:
// redirections to /dev/null and the standard streams. They are not files the
// agent read, and interrupting on them would make shell confinement unusable.
func isShellDevicePath(w string) bool {
	switch w {
	case "/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/fd", ".", "..", "/":
		return true
	}
	return strings.HasPrefix(w, "/dev/fd/") || strings.HasPrefix(w, "/dev/std")
}

// hasCommandParam reports whether the call carries a command-shaped parameter,
// which is what makes a shell-shaped call a shell call rather than a reader
// that a harness happened to group as shell.
func hasCommandParam(fields map[string]interface{}) bool {
	if s, ok := fields["parameters.command"].(string); ok && strings.TrimSpace(s) != "" {
		return true
	}
	if s, ok := fields["parameters.cmd"].(string); ok && strings.TrimSpace(s) != "" {
		return true
	}
	if params := parseParamsFromFields(fields); params != nil {
		return firstString(params, "command", "cmd", "command_line", "script") != ""
	}
	return false
}

// pathLikeWord reports whether a shell word can be read as a path. Anything
// holding a separator counts, so src/main.go is resolved (against the cwd) and
// judged like an absolute path; a bare flag or command name does not. On
// Windows a backslash is a separator too: a quoted 'C:\Users\x\f' keeps it.
func pathLikeWord(w string) bool {
	if w == "" || strings.HasPrefix(w, "-") {
		return false
	}
	if netWindows && strings.Contains(w, `\`) {
		return true
	}
	return strings.Contains(w, "/") || w == "." || w == ".." || w == "~"
}

// shellCallFromFields reports whether the flattened field map describes a
// shell-executing call: the harness's own tool group, or a tool name the shell
// classifier knows.
func shellCallFromFields(fields map[string]interface{}) bool {
	if g, ok := fields["tool_group"].(string); ok && strings.EqualFold(strings.TrimSpace(g), "shell") {
		return true
	}
	if n, ok := fields["tool_name"].(string); ok {
		return isShellTool(n)
	}
	return false
}

// namesProtectedRead reports whether the text of a shell command names any
// protected-read prefix. commandTextNamesProtected is the same text rule the
// write-side primitive uses to decide when a shell hit counts for a tool whose
// name only says "group shell"; here a naming is enough, because the point is
// that a secret was put in front of the model, not that it was modified.
//
// A bare glob word given to a program that prints names or sizes
// (metadataGlobAt) is not counted: `echo *` and `du -sh *` show no
// file's content.
func namesProtectedRead(cmd string, prefixes, dirs []string) bool {
	if cmd = metadataGlobAt(cmd, prefixes, dirs); cmd == "" {
		return false
	}
	return commandTextNamesProtected(cmd, prefixes, dirs)
}

// recursiveShellMarkers name a command that walks a directory tree rather than
// opening one file. Kept short and readable on purpose: it is a detector for
// the ordinary recursive readers, not a shell parser.
var recursiveShellMarkers = []string{
	" -r", " -R", " --recursive", " -exec", " -execdir", " -delete", " --include",
	" -a ", " find ", " rsync ", " du ", " tar ", " xargs ", " tree ",
}

// recursiveShellReachesDenied reports whether a recursive command names a
// directory that CONTAINS a denied prefix, which is the one shape of read that
// a mention rule cannot see: the command text never spells the denied path,
// because it names the parent and lets the walk reach the child.
func recursiveShellReachesDenied(cmd string, prefixes, dirs []string) bool {
	// Native Windows shells keep backslashes as path separators: the text
	// is also read with them as slashes, as commandTextNamesProtected and
	// the write check read it. A native reading is not read natively again.
	if netWindows && strings.Contains(cmd, `\`) {
		for _, text := range windowsNativeTexts(cmd) {
			if recursiveTextReachesDenied(text, prefixes, dirs) {
				return true
			}
		}
	}
	return recursiveTextReachesDenied(cmd, prefixes, dirs)
}

// recursiveTextReachesDenied is recursiveShellReachesDenied for one reading
// of the text.
func recursiveTextReachesDenied(cmd string, prefixes, dirs []string) bool {
	// du -sh * walks the directories the glob matches for their sizes
	// only (metadataGlobAt).
	if cmd = metadataGlobAt(cmd, prefixes, dirs); cmd == "" {
		return false
	}
	padded := " " + strings.Join(strings.Fields(recursiveMarkerText(cmd)), " ") + " "
	hasMarker := false
	for _, m := range recursiveShellMarkers {
		if strings.Contains(padded, m) {
			hasMarker = true
			break
		}
	}
	if hasMarker {
		if paths, ok := shellPathsMentioned(cmd, dirs); ok {
			for _, p := range paths {
				for _, pref := range prefixes {
					if matchProtected(pref, p) {
						return true
					}
				}
			}
		}
	}
	// The markers are text. The rule below reads each simple command as
	// words, so it also sees a bundle (grep -nr, ls -laR), grep -d recurse
	// and a program that walks a tree by itself (rg, fd, find).
	return recursiveDirWordReachesDenied(cmd, prefixes, dirs)
}

// markerExactProgs are programs whose words commandRecurses reads exactly, so
// the text markers do not judge them: echo and printf print their words (echo
// "-r" ~), ls -r sorts in reverse, and tar -x and -t read an archive, not the
// directory of -C.
var markerExactProgs = map[string]bool{"echo": true, "printf": true, "ls": true, "tar": true}

// recursiveMarkerText is cmd without the simple commands of markerExactProgs
// that commandRecurses says do not walk a tree. A command with a word the
// tokenizer could not resolve ($(...), $VAR) is kept: its text may run more.
func recursiveMarkerText(cmd string) string {
	toks := tokenizeShellZsh(cmd)
	var b strings.Builder
	dropped := false
	for _, seg := range splitShellSegments(toks) {
		all := commandWords(seg)
		words, viaXargs := stripCommandPrefixXargs(all)
		// A walk that skips hidden entries is judged by the word rule
		// alone, which knows what it does not enter.
		if markerExactCommand(words) || walkSkipsHidden(all[:len(all)-len(words)], words, viaXargs) {
			dropped = true
			continue
		}
		for _, t := range seg {
			if t.kind == tokWord {
				b.WriteString(t.raw)
			} else {
				b.WriteString(t.value)
			}
			b.WriteByte(' ')
		}
	}
	if !dropped {
		return cmd
	}
	return b.String()
}

// markerExactCommand reports whether words, a simple command with its
// wrappers removed, is a fully resolved command of markerExactProgs that
// does not walk a tree.
func markerExactCommand(words []shellToken) bool {
	if len(words) == 0 || !markerExactProgs[filepath.Base(words[0].value)] {
		return false
	}
	for _, w := range words {
		if w.unresolved {
			return false
		}
	}
	return !commandRecurses(wordValues(words))
}

// tarReadsTree reports whether a tar command reads the files it names: any
// mode but extract (-x, --extract, --get) and list (-t, --list). The mode is
// read from the first word without a dash (tar xf a.tar) and from short
// option bundles; an unknown mode counts as reading.
func tarReadsTree(args []string) bool {
	extractOrList, reads := false, false
	for i, a := range args {
		var letters string
		switch {
		case a == "--":
			i = len(args)
		case a == "--extract" || a == "--get" || a == "--list":
			extractOrList = true
		case a == "--create" || a == "--append" || a == "--update" || a == "--diff" || a == "--compare" || a == "--delete":
			reads = true
		case strings.HasPrefix(a, "--"):
		case strings.HasPrefix(a, "-"):
			letters = a[1:]
		case i == 0:
			letters = a // old style: tar xf a.tar
		}
		if i >= len(args) {
			break
		}
		for _, c := range letters {
			switch c {
			case 'x', 't':
				extractOrList = true
			case 'c', 'r', 'u', 'd', 'A':
				reads = true
			}
			if strings.ContainsRune("fCbHIKLNTVgX", c) {
				break // the rest of the word is this option's value
			}
		}
	}
	return reads || !extractOrList
}

// recursiveByDefault are programs that walk a directory tree they are given
// without an option asking for it.
var recursiveByDefault = map[string]bool{
	"rg": true, "fd": true, "fdfind": true, "find": true, "bfs": true,
	"tree": true, "du": true, "ag": true, "ack": true, "ack-grep": true,
	"rgrep": true, "tar": true, "rsync": true,
}

// commandRecurses reports whether one simple command, its words with quotes
// removed and its wrappers peeled, walks a directory tree: a program in
// recursiveByDefault, or an option that asks for it as a word or inside a
// bundle of short options (-r, -R, -nr, -laR; for ls only -R, which is
// recursive there while -r is reverse order), --recursive, grep's
// -d recurse and --directories=recurse, cp -a, or a find action.
func commandRecurses(vals []string) bool {
	if len(vals) == 0 {
		return false
	}
	prog := filepath.Base(vals[0])
	switch prog {
	case "echo", "printf":
		return false // they print their words
	case "tar":
		return tarReadsTree(vals[1:])
	}
	if recursiveByDefault[prog] {
		return true
	}
	args := vals[1:]
	for i, a := range args {
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		switch {
		case a == "--":
			return false
		case a == "--recursive", a == "--dereference-recursive", a == "--archive",
			a == "-exec", a == "-execdir", a == "-delete", strings.HasPrefix(a, "--include"):
			return true
		case a == "--directories=recurse", a == "--directories" && next == "recurse":
			return true
		case strings.HasPrefix(a, "--"):
		case strings.HasPrefix(a, "-") && len(a) > 1:
			letters := a[1:]
			if k := strings.IndexByte(letters, 'd'); k >= 0 && prog != "ls" {
				// grep -d ACTION, -dACTION, -nd ACTION
				if v := letters[k+1:]; v == "recurse" || (v == "" && next == "recurse") {
					return true
				}
				letters = letters[:k]
			}
			if strings.IndexByte(letters, 'R') >= 0 {
				return true
			}
			if prog != "ls" && strings.IndexByte(letters, 'r') >= 0 {
				return true
			}
			if (prog == "cp" || prog == "scp") && strings.IndexByte(letters, 'a') >= 0 {
				return true
			}
		}
	}
	return false
}

// hiddenSkippingWalkers are the programs that walk a tree, print names only,
// and by default neither list nor enter an entry whose name starts with a
// dot: ls -R, fd and tree. Per program, the short option letters and the
// starts of the long options that make the walk show hidden entries or
// follow symbolic links (a link with a plain name can point at a hidden
// directory). find, du, rsync and the content searches (grep -r, rg, ag)
// are not listed: they enter hidden directories, or a configuration file
// can make them do so.
var hiddenSkippingWalkers = map[string]struct {
	short string
	long  []string
}{
	// -a, -A and -f (which implies -a) show hidden entries; -L follows links.
	"ls": {short: "aAfL", long: []string{"--a", "--de"}},
	// -H and -u (unrestricted) show hidden entries; -L follows links.
	"fd":     {short: "HuL", long: []string{"--hid", "--u", "--fol", "--L"}},
	"fdfind": {short: "HuL", long: []string{"--hid", "--u", "--fol", "--L"}},
	// -a shows hidden entries, -l follows links, --fromfile reads a listing.
	"tree": {short: "al", long: []string{"--a", "--fo", "--fr"}},
}

// privilegeWrappers run a command as another user. BSD and macOS ls lists
// hidden entries by itself when it runs as the superuser.
var privilegeWrappers = map[string]bool{"sudo": true, "doas": true, "run0": true, "pkexec": true, "su": true}

// currentUserIsRoot reports whether the guard, and so the command it judges,
// runs as the superuser. A test replaces it.
var currentUserIsRoot = func() bool { return os.Geteuid() == 0 }

// walkSkipsHidden reports whether a simple command is a hiddenSkippingWalkers
// walk that does not show hidden entries: every word is known, no option asks
// for hidden entries or for links to be followed, and its operands do not come
// from standard input (xargs, parallel). wrappers are the words that stood
// before the command name (sudo, env, nice ...).
func walkSkipsHidden(wrappers, words []shellToken, viaXargs bool) bool {
	if viaXargs || len(words) == 0 {
		return false
	}
	prog := filepath.Base(words[0].value)
	opts, ok := hiddenSkippingWalkers[prog]
	if !ok {
		return false
	}
	if prog == "ls" {
		if currentUserIsRoot() {
			return false
		}
		for _, w := range wrappers {
			if w.unresolved || privilegeWrappers[filepath.Base(zshCommandName(w.value))] {
				return false
			}
		}
	}
	for _, w := range words {
		if w.unresolved {
			return false
		}
	}
	for _, a := range wordValues(words[1:]) {
		switch {
		case a == "--":
			return true
		case strings.HasPrefix(a, "--"):
			for _, l := range opts.long {
				if strings.HasPrefix(a, l) {
					return false
				}
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			if strings.ContainsAny(a[1:], opts.short) {
				return false
			}
		}
	}
	return true
}

// hiddenBelow reports whether the denied path pref lies under the walk root
// behind a hidden entry: a part of pref below root whose name starts with a
// dot. A pref with a wildcard is never judged hidden.
func hiddenBelow(pref, root string) bool {
	if strings.ContainsAny(pref, "*?[") {
		return false
	}
	p := path.Clean(normalizeIfWindowsPath(pref))
	r := path.Clean(normalizeIfWindowsPath(root))
	if ignoresCase(pref) {
		p, r = strings.ToLower(p), strings.ToLower(r)
	}
	var rel string
	switch {
	case r == "/" && strings.HasPrefix(p, "/"):
		rel = p[1:]
	case strings.HasPrefix(p, r+"/"):
		rel = p[len(r)+1:]
	default:
		return false
	}
	for _, part := range strings.Split(rel, "/") {
		if strings.HasPrefix(part, ".") {
			return true
		}
	}
	return false
}

// searchValueOpts are, per program, the short option letters and the long
// options that take the next word as their value, and the ones among them
// whose value is the search pattern. A value read as an operand made
// `cd && grep -r -e PRIVATE` look like a search of a named path. A letter
// listed here that does not take a value in some version can only make the
// command look like it walks the directory it runs in, the safe answer.
type searchOpts struct {
	short, patternShort string
	long, patternLong   map[string]bool
	// noPattern are options after which the command takes no positional
	// pattern: rg --files and ack -f list files.
	noPattern map[string]bool
	// pathLong are long options whose value is a directory searched.
	pathLong map[string]bool
}

func optSet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

var grepSearchOpts = searchOpts{
	short: "efmABCdD", patternShort: "ef",
	long: optSet("--regexp", "--file", "--max-count", "--after-context", "--before-context", "--context",
		"--directories", "--devices", "--include", "--exclude", "--exclude-from", "--exclude-dir", "--label",
		"--binary-files", "--group-separator", "--max-depth", "--threads"),
	patternLong: optSet("--regexp", "--file"),
}

var searchOptsByProg = map[string]searchOpts{
	"grep": grepSearchOpts, "egrep": grepSearchOpts, "fgrep": grepSearchOpts, "rgrep": grepSearchOpts,
	"rg": {
		short: "efgtTABCmdjMEr", patternShort: "ef",
		long: optSet("--regexp", "--file", "--glob", "--iglob", "--type", "--type-not", "--type-add", "--type-clear",
			"--after-context", "--before-context", "--context", "--max-count", "--max-depth", "--maxdepth", "--threads",
			"--max-columns", "--encoding", "--replace", "--sort", "--sortr", "--color", "--colors", "--context-separator",
			"--field-context-separator", "--field-match-separator", "--path-separator", "--pre", "--pre-glob",
			"--ignore-file", "--max-filesize", "--dfa-size-limit", "--regex-size-limit", "--engine", "--hostname-bin",
			"--hyperlink-format", "--generate"),
		patternLong: optSet("--regexp", "--file"),
		noPattern:   optSet("--files", "--type-list"),
	},
	"ag": {
		short: "ABCGgmpW", patternShort: "g",
		long: optSet("--after", "--before", "--context", "--file-search-regex", "--max-count", "--path-to-ignore",
			"--ignore", "--ignore-dir", "--depth", "--pager", "--width"),
	},
	"ack": {
		short: "ABCmg", patternShort: "g",
		long:        optSet("--match", "--max-count", "--after-context", "--before-context", "--context", "--type", "--ignore-dir", "--ignore-file"),
		patternLong: optSet("--match"),
		noPattern:   optSet("-f"),
	},
	"fd": {
		short: "etEdjScoT",
		long: optSet("--extension", "--type", "--exclude", "--max-depth", "--min-depth", "--exact-depth", "--threads",
			"--size", "--changed-within", "--changed-before", "--change-newer-than", "--change-older-than", "--newer",
			"--older", "--owner", "--color", "--max-results", "--ignore-file", "--batch-size", "--format",
			"--path-separator", "--and", "--search-path", "--base-directory"),
		pathLong: optSet("--search-path", "--base-directory"),
	},
	"tree": {short: "LPIoHT", long: optSet("--charset", "--filelimit", "--timefmt", "--sort", "--hintro", "--houtro")},
	"du":   {short: "BdtX", long: optSet("--exclude", "--max-depth", "--threshold", "--block-size", "--files0-from", "--exclude-from", "--time-style")},
	"ls":   {short: "ITw", long: optSet("--hide", "--ignore", "--format", "--sort", "--time", "--time-style", "--width", "--tabsize", "--block-size", "--quoting-style", "--indicator-style")},
}

func init() {
	searchOptsByProg["ack-grep"] = searchOptsByProg["ack"]
	searchOptsByProg["fdfind"] = searchOptsByProg["fd"]
}

// recursiveOperands reads the argv of a recursive command and returns the
// indexes of the words that name a directory or file it reads, and whether
// it walks the directory it runs in: find, tree, du and ls with no operand,
// and grep, rg, ag, ack and fd with no word after the pattern. Option values
// and the pattern are not operands. A word after "--" always is.
func recursiveOperands(vals []string) (ops []int, walks bool) {
	if len(vals) == 0 {
		return nil, false
	}
	prog := filepath.Base(vals[0])
	if prog == "find" || prog == "bfs" {
		i := 1
	leading:
		for i < len(vals) {
			a := vals[i]
			switch {
			case a == "-H" || a == "-L" || a == "-P" || strings.HasPrefix(a, "-O"):
				i++
			case a == "-D" && i+1 < len(vals):
				i += 2
			default:
				break leading
			}
		}
		for ; i < len(vals); i++ {
			a := vals[i]
			if strings.HasPrefix(a, "-") || a == "(" || a == "!" {
				break // the expression starts; paths stand before it
			}
			ops = append(ops, i)
		}
		return ops, len(ops) == 0
	}
	o := searchOptsByProg[prog]
	patternOpt := false
	var pathOps []int
	afterDD := false
	for i := 1; i < len(vals); i++ {
		a := vals[i]
		switch {
		case afterDD || a == "-" || !strings.HasPrefix(a, "-"):
			ops = append(ops, i)
		case a == "--":
			afterDD = true
		case o.noPattern[a]:
			patternOpt = true
		case strings.HasPrefix(a, "--"):
			name := a
			if k := strings.IndexByte(a, '='); k >= 0 {
				name = a[:k]
			}
			if o.patternLong[name] {
				patternOpt = true
			}
			if o.noPattern[name] {
				patternOpt = true
			}
			if name == a && o.long[a] && i+1 < len(vals) {
				i++
				if o.pathLong[a] {
					pathOps = append(pathOps, i)
				}
			}
		default:
			for k := 1; k < len(a); k++ {
				if o.noPattern["-"+a[k:k+1]] {
					patternOpt = true
				}
				if strings.IndexByte(o.short, a[k]) < 0 {
					continue
				}
				if strings.IndexByte(o.patternShort, a[k]) >= 0 {
					patternOpt = true
				}
				if k == len(a)-1 && i+1 < len(vals) {
					i++ // the value is the next word
				}
				break // the rest of the word is the value
			}
		}
	}
	switch prog {
	case "tree", "du", "ls":
		return ops, len(ops) == 0
	case "grep", "egrep", "fgrep", "rgrep", "rg", "ag", "ack", "ack-grep", "fd", "fdfind":
		if !patternOpt && len(ops) > 0 {
			ops = ops[1:] // the first word is the pattern
		}
		ops = append(ops, pathOps...)
		return ops, len(ops) == 0
	}
	return ops, false
}

// maxReadShellDepth bounds how deep the recursive rule reads the strings of
// sh -c and eval. Text nested deeper is judged a hit.
const maxReadShellDepth = 8

// recursiveDirWordReachesDenied is the recursive rule read per simple
// command. A command that walks a tree (commandRecurses, or one of the
// recursiveShellMarkers) is judged on each of its operands, and so are the
// words ".", ".." and "/", which shellPathsMentioned skips: `grep -rn foo .`
// run in the home directory reads ~/.ssh. A relative operand ("." "./"
// "../x") is read under the directory that command runs in: the working
// directory, moved by each earlier `cd DIR` (a relative DIR from the
// directory tracked so far), and the home directory after a bare `cd`.
// After a cd whose operand the check cannot read, it judges no relative
// operand.
//
// Words are read the way the shell expands them where that is known: $HOME
// is the home directory, $PWD the tracked directory, and a name assigned a
// value earlier in the command (d=~; export D=$HOME) holds that value. The
// string of a shell -c and of eval is read as a command of its own, starting
// in the tracked directory. An operand with a glob is matched against every
// directory above a denied path.
func recursiveDirWordReachesDenied(cmd string, prefixes, dirs []string) bool {
	hit, _ := recursiveReadText(cmd, prefixes, dirs, map[string]string{}, 0)
	return hit
}

// recursiveReadText reads one command text from the directories cur and
// returns whether it reaches a denied prefix and the directories tracked at
// its end.
func recursiveReadText(cmd string, prefixes, cur []string, vars map[string]string, depth int) (bool, []string) {
	if depth > maxReadShellDepth {
		return true, cur
	}
	toks := tokenizeShellZsh(cmd)
	var words []shellToken
	piped := false  // the standard input of the command is a pipe
	fed := false    // a redirection gives it a file or a string as input
	closed := false // a redirection makes it /dev/null or closes it
	judge := func() bool {
		defer func() {
			words = words[:0]
			piped, fed, closed = false, false, false
		}()
		hit, after := recursiveReadCommand(words, prefixes, cur, vars, depth, (piped || fed) && !closed)
		cur = after
		return hit
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch t.kind {
		case tokSep:
			if judge() {
				return true, cur
			}
			piped = t.value == "|" || t.value == "|&"
		case tokWord:
			words = append(words, t)
		default:
			// A redirection. Its operand is not an argument of the command,
			// and one on the standard input decides what rg reads.
			var target *shellToken
			if i+1 < len(toks) && toks[i+1].kind == tokWord {
				target = &toks[i+1]
				i++
			}
			if t.fd != "" && t.fd != "0" {
				continue
			}
			switch t.value {
			case "<", "<>":
				if target != nil && !target.unresolved && target.value == "/dev/null" {
					closed, fed = true, false
				} else {
					fed, closed = true, false
				}
			case "<<", "<<-", "<<<":
				fed, closed = true, false
			case "<&":
				closed, fed = true, false
			}
		}
	}
	return judge(), cur
}

// recursiveReadCommand judges one simple command. stdinFed is true when its
// standard input is a pipe, a file or a string.
func recursiveReadCommand(words []shellToken, prefixes, cur []string, vars map[string]string, depth int, stdinFed bool) (bool, []string) {
	for len(words) > 0 && words[0].raw == words[0].value && shellPrefixWords[words[0].value] && words[0].value != "time" {
		words = words[1:]
	}
	if len(words) == 0 || readAssignments(words, vars, cur) {
		return false, cur
	}
	stripped, viaXargs := stripCommandPrefixXargs(words)
	if len(stripped) == 0 {
		return false, cur
	}
	wrappers := words[:len(words)-len(stripped)]
	res := make([]shellToken, len(stripped))
	for i, w := range stripped {
		res[i] = w
		if v, ok := expandReadWord(w, vars, cur); ok && w.unresolved {
			res[i] = shellToken{kind: tokWord, value: v, raw: w.raw, marked: v}
			// The text rule reads the word as written (/srv/$x/key), so a
			// protected path spelled through a tracked variable is judged
			// here, by its value.
			if rootedWord(v) {
				forms := []string{path.Clean(v)}
				if netWindows && strings.HasPrefix(v, "/") {
					forms = append(forms, windowsRootedForms(path.Clean(v), !gitBashSwitchWord(v))...)
				}
				for _, pref := range prefixes {
					for _, form := range forms {
						if matchProtected(form, pref) {
							return true, cur
						}
					}
				}
			}
		}
	}
	if res[0].unresolved {
		return false, cur
	}
	name := res[0].value
	prog := filepath.Base(name)
	switch {
	case name == "cd" || name == "pushd":
		return false, readCdTarget(name, res[1:], cur)
	case name == "popd":
		return false, nil
	case prog == "eval":
		parts := make([]string, 0, len(res)-1)
		for _, w := range res[1:] {
			if w.unresolved {
				parts = append(parts, w.marked)
			} else {
				parts = append(parts, w.value)
			}
		}
		return recursiveReadText(strings.Join(parts, " "), prefixes, cur, vars, depth+1)
	case isShellInterpreter(prog):
		for _, c := range parseShellCall(name, stripped[1:]).commands {
			text := c.marked
			if v, ok := expandReadWord(c, vars, cur); ok {
				text = v
			}
			inner := make(map[string]string, len(vars))
			for k, v := range vars {
				inner[k] = v
			}
			if hit, _ := recursiveReadText(text, prefixes, cur, inner, depth+1); hit {
				return true, cur
			}
		}
		return false, cur
	case prog == "rm":
		// rm walks a tree to delete it and reads no file into the context;
		// the irreversible rules judge `rm -rf /`.
		return false, cur
	case prog == "git":
		return gitGrepNoIndexReachesDenied(res[1:], prefixes, cur), cur
	}
	return recursiveWordsReachDenied(res, prefixes, cur, stdinFed, walkSkipsHidden(wrappers, res, viaXargs)), cur
}

// recursiveWordsReachDenied judges the words of one command, its wrappers
// removed and its expansions read, under the directories cur. skipsHidden is
// walkSkipsHidden for the command: a walk that does not enter hidden entries
// does not reach a denied path behind one (ls -R ~ and ~/.ssh).
func recursiveWordsReachDenied(res []shellToken, prefixes, cur []string, stdinFed, skipsHidden bool) bool {
	var b strings.Builder
	b.WriteString(" ")
	for _, w := range res {
		b.WriteString(w.value)
		b.WriteString(" ")
	}
	padded := b.String()
	if markerExactCommand(res) {
		return false
	}
	marked := false
	for _, m := range recursiveShellMarkers {
		if strings.Contains(padded, m) {
			marked = true
			break
		}
	}
	vals := wordValues(res)
	recurses := commandRecurses(vals)
	if !marked && !recurses {
		return false
	}
	ops, walks := recursiveOperands(vals)
	judged := res[1:]
	if recurses && walks && !(stdinFed && searchesPipedInputCall(vals)) {
		// `cd && grep -r PRIVATE`: the walk starts at the directory the
		// command runs in.
		judged = append([]shellToken{{kind: tokWord, value: ".", raw: ".", marked: "."}}, judged...)
	}
	for _, w := range judged {
		if w.unresolved {
			continue
		}
		v := strings.TrimSpace(w.value)
		var base []string
		switch {
		case v == "/":
			base = []string{"/"}
		case v == "." || v == ".." || strings.HasPrefix(v, "./") || strings.HasPrefix(v, "../"):
			base = cur
		case !recurses || v == "" || strings.HasPrefix(v, "-"):
			continue
		case strings.HasPrefix(v, "/") || strings.HasPrefix(v, "~"):
			base = []string{""} // names its own place
		default:
			base = cur
		}
		for _, d := range base {
			for _, c := range canonicalCandidatesBase(d, v) {
				for _, pref := range prefixes {
					if c != "" && matchProtected(pref, c) && !(skipsHidden && hiddenBelow(pref, c)) {
						return true
					}
				}
			}
		}
	}
	if recurses {
		for _, k := range ops {
			if w := res[k]; !w.unresolved && strings.ContainsAny(w.value, "*?[") && globReachesDenied(w.value, prefixes, cur) {
				return true
			}
		}
	}
	return false
}

// globReachesDenied reports whether a glob operand can match a denied path,
// a directory above one, or a path inside one: each part of the pattern is
// matched (path.Match) against the same part of the denied path. No file
// system is read.
func globReachesDenied(pattern string, prefixes, cur []string) bool {
	var cands []string
	switch {
	case strings.HasPrefix(pattern, "/"):
		cands = []string{pattern}
		// On Windows /U* is under the root of a drive and /c/U* is the
		// Git bash form of C:/U*.
		if netWindows {
			for _, form := range windowsRootedForms(path.Clean(pattern), true) {
				cands = append(cands, filepath.ToSlash(form))
			}
		}
	case rootedWord(pattern):
		cands = []string{pattern}
	case pattern == "~" || strings.HasPrefix(pattern, "~/"):
		if home, err := shellHomeDir(); err == nil && home != "" {
			cands = []string{home + pattern[1:]}
		}
	default:
		for _, d := range cur {
			if d = filepath.ToSlash(d); rootedWord(d) {
				cands = append(cands, strings.TrimRight(d, "/")+"/"+pattern)
			}
		}
	}
	for _, c := range cands {
		pp := strings.Split(path.Clean(c), "/")
		for _, pref := range prefixes {
			qp := strings.Split(path.Clean(filepath.ToSlash(pref)), "/")
			n := len(pp)
			if len(qp) < n {
				n = len(qp)
			}
			match := true
			for i := 0; i < n && match; i++ {
				ok, err := path.Match(pp[i], qp[i])
				match = err == nil && ok
			}
			if match {
				return true
			}
		}
	}
	return false
}

// readCdTarget returns the directories a cd or pushd moves to from cur: a
// relative operand is read under each tracked directory, a bare cd goes to
// the home directory, and an operand the check cannot read leaves no
// tracked directory.
func readCdTarget(name string, args []shellToken, cur []string) []string {
	// The operands after cd's own options (-L, -P, -e, -@, --).
	ops := args
	for len(ops) > 0 && !ops[0].unresolved && len(ops[0].value) > 1 && ops[0].value[0] == '-' {
		dd := ops[0].value == "--"
		ops = ops[1:]
		if dd {
			break
		}
	}
	target := ""
	switch {
	case len(ops) == 0 && name == "cd":
		target = "~" // a bare cd goes to the home directory
	case len(ops) == 1 && !ops[0].unresolved && ops[0].value != "-" && ops[0].value != "":
		target = ops[0].value
	default:
		return nil
	}
	if target == "~" || strings.HasPrefix(target, "~/") || strings.HasPrefix(target, "/") || volumeNameOf(target) != "" {
		return canonicalCandidatesBase("", target)
	}
	var next []string
	for _, d := range cur {
		next = append(next, canonicalCandidatesBase(d, target)...)
	}
	return next
}

// readAssignments records the values of a command made only of assignments
// (d=~, D=$HOME/x) or of export, declare, typeset, local or readonly with
// assignments, and reports whether the command was one. A value the check
// cannot read removes the name.
func readAssignments(words []shellToken, vars map[string]string, cur []string) bool {
	ws := words
	declared := false
	if w := ws[0]; w.raw == w.value {
		switch w.value {
		case "export", "declare", "typeset", "local", "readonly":
			declared = true
			ws = ws[1:]
			for len(ws) > 0 && strings.HasPrefix(ws[0].value, "-") {
				ws = ws[1:]
			}
		}
	}
	if !declared {
		for _, w := range ws {
			if _, _, ok := splitReadAssign(w.raw); !ok {
				return false
			}
		}
	}
	for _, w := range ws {
		name, raw, ok := splitReadAssign(w.raw)
		if !ok {
			continue
		}
		v, ok := expandReadRaw(raw, vars, cur)
		if !ok {
			delete(vars, name)
			continue
		}
		if strings.HasPrefix(raw, "~") && (v == "~" || strings.HasPrefix(v, "~/")) {
			// The shell expands a tilde at the start of an assigned value.
			v = expandUserPath(v)
		}
		vars[name] = v
	}
	return true
}

// splitReadAssign splits the source text of an assignment word NAME=VALUE.
func splitReadAssign(raw string) (name, value string, ok bool) {
	eq := strings.IndexByte(raw, '=')
	if eq <= 0 || !isNameStart(raw[0]) {
		return "", "", false
	}
	for i := 1; i < eq; i++ {
		if !isNameChar(raw[i]) {
			return "", "", false
		}
	}
	return raw[:eq], raw[eq+1:], true
}

// expandReadWord returns the value of a word with its expansions read
// (expandReadRaw). A word without expansions is its value.
func expandReadWord(w shellToken, vars map[string]string, cur []string) (string, bool) {
	if !w.unresolved {
		return w.value, true
	}
	return expandReadRaw(w.raw, vars, cur)
}

// expandReadRaw reads the source text of one word the way the shell expands
// it, when every expansion in it is a name the check knows: a name in vars,
// HOME (the home directory) or PWD (the tracked directory). ok is false for
// any other expansion: another name, a command substitution, a special
// parameter, a ${...} with an operator, or ANSI-C quoting.
func expandReadRaw(raw string, vars map[string]string, cur []string) (string, bool) {
	var b strings.Builder
	i := 0
	for i < len(raw) {
		if next, closed, ok := skipShellQuoteEnd(raw, i); ok {
			if raw[i] == '$' || !closed {
				return "", false
			}
			b.WriteString(raw[i+1 : next-1])
			i = next
			continue
		}
		switch c := raw[i]; c {
		case '"':
			i++
			for i < len(raw) && raw[i] != '"' {
				switch {
				case raw[i] == '\\' && i+1 < len(raw) && isDquoteEscape(raw[i+1]):
					if raw[i+1] != '\n' {
						b.WriteByte(raw[i+1])
					}
					i += 2
				case raw[i] == '$':
					v, n, ok := readVarRef(raw, i, vars, cur)
					if !ok {
						return "", false
					}
					b.WriteString(v)
					i = n
				case raw[i] == '`':
					return "", false
				default:
					b.WriteByte(raw[i])
					i++
				}
			}
			if i >= len(raw) {
				return "", false
			}
			i++
		case '\\':
			if i+1 < len(raw) && raw[i+1] != '\n' {
				b.WriteByte(raw[i+1])
			}
			i += 2
		case '$':
			if i+1 < len(raw) && (raw[i+1] == '\'' || raw[i+1] == '"') {
				return "", false
			}
			v, n, ok := readVarRef(raw, i, vars, cur)
			if !ok {
				return "", false
			}
			b.WriteString(v)
			i = n
		case '`':
			return "", false
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String(), true
}

// readVarRef reads the expansion that starts with the "$" at raw[i] and
// returns its value and the index after it. A "$" that starts no expansion
// is itself.
func readVarRef(raw string, i int, vars map[string]string, cur []string) (string, int, bool) {
	if i+1 >= len(raw) {
		return "$", i + 1, true
	}
	var name string
	next := 0
	switch c := raw[i+1]; {
	case c == '{':
		end := strings.IndexByte(raw[i+2:], '}')
		if end < 0 {
			return "", 0, false
		}
		name = raw[i+2 : i+2+end]
		next = i + 3 + end
		if name == "" || !isNameStart(name[0]) {
			return "", 0, false
		}
		for k := 1; k < len(name); k++ {
			if !isNameChar(name[k]) {
				return "", 0, false
			}
		}
	case isNameStart(c):
		j := i + 2
		for j < len(raw) && isNameChar(raw[j]) {
			j++
		}
		name, next = raw[i+1:j], j
	case c == '(' || isSpecialParam(c):
		return "", 0, false
	default:
		return "$", i + 1, true
	}
	if v, ok := vars[name]; ok {
		return v, next, true
	}
	switch name {
	case "HOME":
		if home, err := shellHomeDir(); err == nil && home != "" {
			return home, next, true
		}
	case "PWD":
		if len(cur) > 0 && cur[0] != "" {
			return cur[0], next, true
		}
	}
	return "", 0, false
}

// gitGrepNoIndexReachesDenied judges git grep --no-index, which searches the
// files under a directory like grep -r, not the tracked files of a
// repository. git -C DIR moves the directory it runs in.
func gitGrepNoIndexReachesDenied(args []shellToken, prefixes, cur []string) bool {
	i := 0
	for ; i < len(args); i++ {
		a := args[i]
		if a.unresolved {
			return false
		}
		v := a.value
		if !strings.HasPrefix(v, "-") {
			break
		}
		if v == "-C" && i+1 < len(args) {
			i++
			cur = readCdTarget("cd", args[i:i+1], cur)
			continue
		}
		if gitValueOpts[v] {
			i++
		}
	}
	if i >= len(args) || args[i].value != "grep" {
		return false
	}
	rest := args[i+1:]
	noIndex := false
	words := []shellToken{{kind: tokWord, value: "grep", raw: "grep", marked: "grep"}, {kind: tokWord, value: "-r", raw: "-r", marked: "-r"}}
	for k, w := range rest {
		if w.value == "--" {
			words = append(words, rest[k:]...)
			break
		}
		if w.value == "--no-index" {
			noIndex = true
			continue
		}
		words = append(words, w)
	}
	if !noIndex {
		return false
	}
	return recursiveWordsReachDenied(words, prefixes, cur, false, false)
}

// searchesPipedInput are searches that read their standard input, not the
// working directory, when they name no path and their input is a pipe, a
// file or a string (`ssh -G host | rg user`). grep -r and fd walk the
// directory even there.
var searchesPipedInput = map[string]bool{"rg": true, "ag": true, "ack": true, "ack-grep": true}

// searchesPipedInputCall reports whether the command searches its standard
// input when it names no path. rg --files, ack -f and ag -g list the files
// under the directory instead, and so do the ag and ack options that list
// file names; the check reads them as a walk of the directory.
func searchesPipedInputCall(vals []string) bool {
	prog := filepath.Base(vals[0])
	if !searchesPipedInput[prog] {
		return false
	}
	letters := ""
	switch prog {
	case "ag":
		letters = "gGlL"
	case "ack", "ack-grep":
		letters = "fg"
	}
	for _, a := range vals[1:] {
		switch {
		case a == "--":
			return true
		case a == "--files" || a == "--type-list" || a == "--files-with-matches" && prog != "rg" ||
			a == "--files-without-matches" && prog != "rg" || a == "--file-search-regex":
			return false
		case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsAny(a[1:], letters) && letters != "":
			return false
		}
	}
	return true
}
