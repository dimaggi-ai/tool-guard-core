package engine

import (
	"fmt"
	"strings"
	"time"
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
func normalizeKeysForRead(params map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(params))
	for k, v := range params {
		var b strings.Builder
		for _, r := range k {
			if strings.ContainsRune("_-. ", r) {
				continue
			}
			b.WriteRune(unicode.ToLower(r))
		}
		nk := b.String()
		if _, exists := out[nk]; !exists {
			out[nk] = v
		}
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
	// The same budget and recover the write-side primitive uses. A read check
	// that panics or runs long is a DENY: the harness treats a crashed or
	// timed-out hook as a non-blocking error and runs the call, so a check that
	// fails open would open the surface the flag exists to close.
	type verdict struct {
		hit    bool
		reason string
	}
	done := make(chan verdict, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- verdict{true, "protected path: the read check failed, so the call is denied by -protect-read-path"}
			}
		}()
		hit, reason := violatesProtectedReadPaths(env, prefixes)
		done <- verdict{hit, reason}
	}()
	select {
	case v := <-done:
		return v.hit, v.reason
	case <-time.After(protectBudget):
		return true, fmt.Sprintf("protected path: the read check did not end in %s, so the call is denied by -protect-read-path", protectBudget)
	}
}

func violatesProtectedReadPaths(env *domain.ActionEnvelope, prefixes []string) (bool, string) {
	if env == nil || len(prefixes) == 0 {
		return false, ""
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
			for _, reading := range pathReadings(fp.value, dirs) {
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

	if isShellTool(tool) || strings.EqualFold(strings.TrimSpace(env.ToolGroup), "shell") {
		if cmd := firstString(params, "command", "cmd"); cmd != "" {
			if namesProtectedRead(cmd, clean, dirs) {
				return true, "protected path: shell command names a protected-read path denied by -protect-read-path"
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
// judged like an absolute path; a bare flag or command name does not.
func pathLikeWord(w string) bool {
	if w == "" || strings.HasPrefix(w, "-") {
		return false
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
func namesProtectedRead(cmd string, prefixes, dirs []string) bool {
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
	padded := " " + strings.Join(strings.Fields(cmd), " ") + " "
	hasMarker := false
	for _, m := range recursiveShellMarkers {
		if strings.Contains(padded, m) {
			hasMarker = true
			break
		}
	}
	if !hasMarker {
		return false
	}
	paths, ok := shellPathsMentioned(cmd, dirs)
	if !ok {
		return false
	}
	for _, p := range paths {
		for _, pref := range prefixes {
			if matchProtected(pref, p) {
				return true
			}
		}
	}
	return recursiveDirWordReachesDenied(cmd, prefixes, dirs)
}

// recursiveDirWordReachesDenied is the recursive rule for the words ".", ".."
// and "/", which shellPathsMentioned skips: `grep -rn foo .` run in the home
// directory reads ~/.ssh. These words are common in commands that read
// nothing (`git add .`, `echo /`), so the rule is narrower than the one for
// other words. The word must stand in the same simple command as a recursive
// marker, and "." and ".." are read under the directory that command runs in:
// the working directory, changed by each earlier `cd DIR`. After a cd whose
// operand the check cannot read, it judges no "." or ".." word.
func recursiveDirWordReachesDenied(cmd string, prefixes, dirs []string) bool {
	toks := tokenizeShellZsh(cmd)
	cur := dirs
	var words []shellToken
	judge := func() bool {
		defer func() { words = words[:0] }()
		if len(words) == 0 {
			return false
		}
		if first := words[0]; first.kind == tokWord && !first.unresolved && (first.value == "cd" || first.value == "pushd") {
			switch {
			case len(words) == 1:
				cur = []string{"~"}
			case len(words) == 2 && !words[1].unresolved && words[1].value != "-":
				cur = []string{words[1].value}
			default:
				cur = nil
			}
			var next []string
			for _, d := range cur {
				for _, base := range dirs {
					next = append(next, canonicalCandidatesBase(base, d)...)
				}
			}
			cur = next
			return false
		}
		// rm walks a tree to delete it and reads no file into the context;
		// the irreversible rules judge `rm -rf /`.
		if first := words[0]; !first.unresolved && (first.value == "rm" || strings.HasSuffix(first.value, "/rm")) {
			return false
		}
		var b strings.Builder
		b.WriteString(" ")
		for _, w := range words {
			b.WriteString(w.value)
			b.WriteString(" ")
		}
		padded := b.String()
		marked := false
		for _, m := range recursiveShellMarkers {
			if strings.Contains(padded, m) {
				marked = true
				break
			}
		}
		if !marked {
			return false
		}
		for _, w := range words[1:] {
			if w.unresolved {
				continue
			}
			v := strings.TrimSpace(w.value)
			var base []string
			switch v {
			case "/":
				base = []string{"/"}
			case ".", "..":
				base = cur
			default:
				continue
			}
			for _, d := range base {
				for _, c := range canonicalCandidatesBase(d, v) {
					for _, pref := range prefixes {
						if c != "" && matchProtected(pref, c) {
							return true
						}
					}
				}
			}
		}
		return false
	}
	for _, t := range toks {
		if t.kind == tokSep {
			if judge() {
				return true
			}
			continue
		}
		if t.kind == tokWord {
			words = append(words, t)
		}
	}
	return judge()
}
