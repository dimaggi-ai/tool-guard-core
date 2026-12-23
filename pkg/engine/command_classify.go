package engine

import (
	"path"
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

var ghMention = lazyRegexp(`(?i)(^|[^a-z0-9_.-])gh(?:\.exe)?($|[^a-z0-9_.-])`)

// commandSegmentResult is test-visible so learning examples can show every
// segment, including those after the first violation. A match applies the rule effect.
type commandSegmentResult struct {
	Command string
	Match   bool
	Reason  string
	// Unrelated marks a matched segment that is a validated literal pwd or ls.
	// It never changes Match, so gh_read policy results are unaffected.
	Unrelated bool
}

// CommandClass is the outcome of ClassifyCommand.
type CommandClass string

const (
	// CommandVerifiedRead: every segment is a supported gh_read read or helper,
	// or a proven unrelated segment, and at least one is a read or helper.
	CommandVerifiedRead CommandClass = "verified_read"
	// CommandProvenUnrelated: every segment is a validated literal pwd or ls.
	CommandProvenUnrelated CommandClass = "proven_unrelated"
	// CommandUnverified: anything else, including malformed text.
	CommandUnverified CommandClass = "unverified"
)

// ClassifyCommand sorts a complete shell command into one of three classes
// for a hook dispatcher, using the gh_read profile checks. The reason names
// the first unverified segment, or the class. It never executes the command
// and grants nothing by itself.
func ClassifyCommand(cmd string) (CommandClass, string) {
	read := false
	for _, r := range classifyCommandSegments(cmd) {
		switch {
		case !r.Match:
			read = true
		case r.Unrelated:
		default:
			return CommandUnverified, r.Reason
		}
	}
	if read {
		return CommandVerifiedRead, "verified gh read"
	}
	return CommandProvenUnrelated, "validated literal pwd or ls"
}

func evalCommandClassify(c *domain.CommandClassify, fields map[string]interface{}) (bool, string) {
	if strings.TrimSpace(c.Field) == "" || !validCommandProfile(c.Profile) {
		return true, "command_classify: invalid field or profile"
	}
	raw, ok := resolveField(c.Field, fields)
	cmd, isString := raw.(string)
	if c.Profile == "credential_egress" || c.Profile == "credential_egress_hidden" {
		if !ok || !isString {
			return false, ""
		}
		level, why := credEgress(cmd)
		switch {
		case level == credHidden:
			return true, "command_classify: credential sent encoded or through DNS: " + why
		case level == credSent && c.Profile == "credential_egress":
			return true, "command_classify: credential sent to a network program: " + why
		}
		return false, ""
	}
	if c.Profile == "env_egress" {
		// A call with no command string runs no shell text.
		if !ok || !isString {
			return false, ""
		}
		if hit, why := envEgress(cmd, 0); hit {
			return true, "command_classify: environment variables sent off the machine: " + why
		}
		return false, ""
	}
	if c.Profile != "gh_read" {
		// The coding-agent guard profiles. A call with no command string runs
		// no shell text, so neither profile fires: a tool that lands in the
		// shell group by default (an MCP tool) is not a shell command.
		if !ok || !isString {
			return false, ""
		}
		verdict, reason := classifyGuardFor(fields, cmd, guardCwd(fields))
		if (c.Profile == "coding_agent_deny" && verdict == "deny") ||
			(c.Profile == "coding_agent_ask" && verdict == "ask") {
			return true, "command_classify: " + reason
		}
		return false, ""
	}
	if !ok || !isString {
		return true, "command_classify: command is missing or not a string"
	}
	for _, result := range classifyCommandSegments(cmd) {
		if result.Match {
			return true, "command_classify: " + result.Reason
		}
	}
	return false, ""
}

func validCommandProfile(p string) bool {
	switch p {
	case "gh_read", "coding_agent_deny", "coding_agent_ask", "env_egress", "credential_egress", "credential_egress_hidden":
		return true
	}
	return false
}

// guardCwd is the working directory the caller reported, in either spelling
// the hook uses.
func guardCwd(fields map[string]interface{}) string {
	for _, k := range []string{"cwd", "parameters.cwd"} {
		if v, ok := resolveField(k, fields); ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func classifyCommandSegments(cmd string) []commandSegmentResult {
	// Check raw text before the shared tokenizer can remove continuations or
	// treat legacy arithmetic syntax as literal text.
	if strings.Contains(cmd, "\\\n") {
		return []commandSegmentResult{{cmd, true, "line continuation is not verified", false}}
	}
	if strings.Contains(cmd, "$[") {
		return []commandSegmentResult{{cmd, true, "legacy arithmetic expansion is unresolved", false}}
	}
	for i := 0; i < len(cmd); i++ {
		if (cmd[i] < 32 && cmd[i] != '\t' && cmd[i] != '\n') || cmd[i] == 127 {
			return []commandSegmentResult{{cmd, true, "unsupported control character", false}}
		}
	}
	if strings.TrimSpace(cmd) == "" {
		return []commandSegmentResult{{cmd, true, "empty command", false}}
	}
	if commandHasComment(cmd) {
		return []commandSegmentResult{{cmd, true, "shell comment is not verified", false}}
	}
	var results []commandSegmentResult
	var segment []shellToken
	flush := func() {
		if len(segment) == 0 {
			return
		}
		var raw []string
		for _, t := range segment {
			if t.kind == tokWord {
				raw = append(raw, t.raw)
			} else {
				raw = append(raw, t.value)
			}
		}
		match, reason := classifyCommandSegment(segment)
		results = append(results, commandSegmentResult{strings.Join(raw, " "), match, reason, match && provenUnrelatedSegment(segment)})
		segment = nil
	}
	pendingCommand := false
	for _, t := range tokenizeShell(cmd) {
		if t.kind != tokSep {
			segment = append(segment, t)
			pendingCommand = false
			continue
		}
		if (t.value == "&&" || t.value == "||" || t.value == "|" || t.value == "|&" || t.value == ";" || t.value == "&") && len(segment) == 0 {
			results = append(results, commandSegmentResult{t.value, true, "control operator has no command", false})
		}
		flush()
		switch t.value {
		case "|&":
			results = append(results, commandSegmentResult{t.value, true, "stderr pipe redirection is not verified", false})
			pendingCommand = true
		case "&&", "||", "|":
			pendingCommand = true
		case ";", "&":
			if pendingCommand {
				results = append(results, commandSegmentResult{t.value, true, "control operator has no command", false})
			}
		case "\n":
		default:
			results = append(results, commandSegmentResult{t.value, true, "unsupported shell control syntax", false})
		}
	}
	flush()
	if pendingCommand {
		results = append(results, commandSegmentResult{cmd, true, "control operator has no following command", false})
	}
	if len(results) == 0 {
		results = append(results, commandSegmentResult{cmd, true, "empty command", false})
	}
	return results
}

// provenUnrelatedSegment accepts only the bare programs pwd (with -L or -P)
// and ls with literal words: no redirections, expansions, substitutions,
// assignments or gh mentions. Neither program writes files or runs others.
func provenUnrelatedSegment(tokens []shellToken) bool {
	if len(tokens) == 0 {
		return false
	}
	for _, t := range tokens {
		if t.kind != tokWord || t.unresolved || !commandLiteral(t.raw) ||
			strings.ContainsAny(t.raw, "$`(){}<>|;&\\") ||
			ghMention.MatchString(t.raw) || ghMention.MatchString(t.value) || ghMention.MatchString(commandMentionText.Replace(t.raw)) {
			return false
		}
	}
	switch tokens[0].raw {
	case "pwd":
		for _, t := range tokens[1:] {
			if t.raw != "-L" && t.raw != "-P" {
				return false
			}
		}
		return true
	case "ls":
		return true
	}
	return false
}

// Check comments before tokenization: quotes in a comment must not hide later
// commands by being interpreted as quotes that span a newline.
func commandHasComment(cmd string) bool {
	var quote byte
	wordStart := true
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if quote == 0 {
			if next, ok := skipShellQuote(cmd, i); ok {
				i = next - 1
				wordStart = false
				continue
			}
		}
		if c == '\\' && (quote == 0 || (i+1 < len(cmd) && isDquoteEscape(cmd[i+1]))) {
			if i+1 < len(cmd) && cmd[i+1] != '\n' {
				wordStart = false
			}
			i++
			continue
		}
		if quote == '"' {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '#' && wordStart {
			return true
		}
		if c == '"' {
			quote = c
		}
		wordStart = strings.ContainsRune(" \t\n;&|()<>", rune(c))
	}
	return false
}

var commandMentionText = strings.NewReplacer("\\\n", "", "'", "", "\"", "", "\\", "")

func classifyCommandSegment(tokens []shellToken) (bool, string) {
	for _, t := range tokens {
		if strings.Contains(t.raw, "$'") || strings.Contains(t.raw, "$\"") {
			return true, "ANSI-C or locale quoting is not verified"
		}
		// Reject substitutions even in otherwise unrelated commands. Inspecting
		// their output cannot establish that executing their bodies is read-only.
		if strings.Contains(t.raw, "$(") || strings.ContainsAny(t.raw, "`{}") || strings.HasPrefix(t.value, "<<") {
			return true, "substitution, group or here-document is unresolved"
		}
	}
	words := commandWords(tokens)
	if len(words) == 0 {
		return true, "segment has no literal program"
	}
	head := words[0]
	program := strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(head.value, "\\", "/"))), ".exe")
	if program == "gh" && head.raw != "gh" {
		return true, "gh program name is not the exact literal gh"
	}
	if head.unresolved || head.raw != head.value || strings.ContainsAny(head.raw, "*?[]~\\") {
		return true, "program name is not a bare literal"
	}
	switch path.Base(head.value) {
	case "eval", "fc", "sh", "bash", "env", "command", "exec", "xargs", "sudo", "nohup", "time",
		"nice", "timeout", "source", ".", "builtin", "alias", "unalias", "hash", "enable",
		"export", "unset", "set", "shopt", "declare", "typeset", "local", "readonly",
		"zsh", "dash", "ksh", "fish", "watch", "parallel", "runuser", "if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac", "function", "!", "coproc", "select":
		return true, "wrapper or shell grammar is not verified"
	}
	if strings.Contains(head.value, "=") {
		return true, "assignment scope is unresolved"
	}
	if program != "gh" {
		for _, t := range tokens {
			if t.kind != tokWord {
				continue
			}
			if ghMention.MatchString(t.raw) || ghMention.MatchString(t.value) || ghMention.MatchString(commandMentionText.Replace(t.raw)) {
				return true, "gh appears inside another command"
			}
			if t.unresolved || !commandLiteral(t.raw) {
				return true, "unresolved word in another command"
			}
		}
		for _, t := range tokens {
			if t.kind != tokWord {
				return true, "redirection in helper segment is not verified"
			}
		}
		if head.raw == "jq" && len(words) == 2 && words[1].value == ".title" {
			return false, "verified jq .title helper"
		}
		return true, "unsupported command form"
	}
	for _, t := range tokens {
		if t.kind != tokWord {
			return true, "redirection in gh segment is not verified"
		}
		if t.unresolved || !commandLiteral(t.raw) {
			return true, "gh argument is unresolved or malformed"
		}
	}
	return classifyGH(wordValues(words)[1:])
}

// commandLiteral checks the syntax the shared detector intentionally tolerates:
// unmatched quotes, trailing escapes and runtime glob/tilde expansion. It does
// not resolve any expansion. Quoted query punctuation remains literal.
// It also rejects unquoted characters that zsh can expand under EXTENDED_GLOB
// (`^`, `#`), EQUALS and MAGIC_EQUAL_SUBST (`=` at word start or after an
// unquoted `=` or `:`) and history expansion (`!` outside single quotes).
// Empty quotes do not end a word start or separate an `=` from what precedes it.
func commandLiteral(raw string) bool {
	double := false
	start, afterAssign := true, false
	for i := 0; i < len(raw); i++ {
		if !double {
			if next, closed, ok := skipShellQuoteEnd(raw, i); ok {
				if raw[i] == '$' || !closed {
					return false
				}
				if next > i+2 {
					start, afterAssign = false, false
				}
				i = next - 1
				continue
			}
		}
		c := raw[i]
		if c == '\\' {
			i++
			if i == len(raw) {
				return false
			}
			start, afterAssign = false, false
			continue
		}
		if double {
			if c == '"' {
				double = false
				continue
			}
			if c == '!' {
				return false
			}
			start, afterAssign = false, false
			continue
		}
		if c == '"' {
			double = true
			continue
		}
		if strings.ContainsRune("*?[]~^#!", rune(c)) || c == '=' && (start || afterAssign) {
			return false
		}
		start, afterAssign = false, c == '=' || c == ':'
	}
	return !double
}

// Flags are a deliberately small subset of gh 2.102.0 (2026-09-30) manual pages:
// gh-pr, gh-issue, gh-repo and gh-release. Unknown flags never pass.
// Values are consumed before deciding which words name commands.
func ghFlag(name, group, verb string) (takesValue, known bool) {
	switch name {
	case "--repo", "-R":
		return true, group == "" || group == "pr" || group == "issue" || group == "release"
	case "--help":
		return false, true
	}
	if !ghReadVerb(group, verb) {
		return false, false
	}
	// --jq/-q is omitted on purpose: gh evaluates the filter with gojq's
	// environment loader, so `env` and `$ENV` expose the process environment.
	if verb != "diff" && name == "--json" {
		return true, true
	}
	if (group == "pr" || group == "issue") && verb == "view" {
		switch name {
		case "--comments", "-c":
			return false, true
		}
	}
	if verb == "list" {
		switch name {
		case "--limit", "-L":
			return true, true
		}
	}
	if (group == "pr" || group == "issue") && verb == "list" {
		switch name {
		case "--state", "-s", "--assignee", "-a", "--author", "-A", "--label", "-l", "--search", "-S":
			return true, true
		}
	}
	if group == "pr" && verb == "diff" {
		switch name {
		case "--color":
			return true, true
		case "--patch", "--name-only":
			return false, true
		}
	}
	if group == "pr" && verb == "checks" && name == "--required" {
		return false, true
	}
	return false, false
}

func ghReadVerb(group, verb string) bool {
	switch group {
	case "pr":
		return verb == "view" || verb == "list" || verb == "status" || verb == "diff" || verb == "checks"
	case "issue":
		return verb == "view" || verb == "list" || verb == "status"
	case "repo", "release":
		return verb == "view" || verb == "list"
	}
	return false
}

func classifyGH(args []string) (bool, string) {
	group, verb := "", ""
	var operands []string
	var parsedFlags []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			// Short clusters are parsed one letter at a time. Value-taking flags
			// consume the remaining suffix, so an attached value cannot hide a later flag.
			flags := []string{arg}
			short := !strings.HasPrefix(arg, "--")
			if short {
				flags = nil
				for j := 1; j < len(arg); j++ {
					name := "-" + string(arg[j])
					flags = append(flags, name)
					takesValue, known := ghFlag(name, group, verb)
					if !known {
						return true, "unknown gh option"
					}
					if takesValue {
						if j+1 < len(arg) {
							flags[len(flags)-1] += "=" + strings.TrimPrefix(arg[j+1:], "=")
						}
						break
					}
				}
				if len(flags) == 0 {
					return true, "unsupported gh option form"
				}
			}
			for _, flag := range flags {
				name, value, attached := strings.Cut(flag, "=")
				parsedFlags = append(parsedFlags, name)
				takesValue, known := ghFlag(name, group, verb)
				if !known {
					return true, "unknown gh option"
				}
				if takesValue {
					if !attached {
						i++
						if i >= len(args) {
							return true, "missing gh option value"
						}
						value = args[i]
					}
					if value == "" || strings.HasPrefix(value, "-") {
						return true, "invalid gh option value"
					}
					// gh also accepts HOST/OWNER/REPO and URLs here, which select another host.
					if (name == "--repo" || name == "-R") && !ghRepoName(value) {
						return true, "unsupported gh repository selector"
					}
				} else if attached {
					return true, "unsupported boolean option value"
				}
			}
			continue
		}
		if group == "" {
			if arg == "" {
				return true, "empty gh command argument"
			}
			group = arg
			// No host or route allowlist is approved, path shape does not establish API
			// semantics, and ambient GH_HOST or gh configuration is not observable.
			if group == "api" {
				return true, "gh api is not verified"
			}
			continue
		}
		if verb == "" {
			if arg == "" {
				return true, "empty gh command argument"
			}
			verb = arg
			if (group == "pr" || group == "issue") && verb == "new" {
				verb = "create"
			}
			if (group == "pr" || group == "issue" || group == "repo" || group == "release") && verb == "ls" {
				verb = "list"
			}
			continue
		}
		operands = append(operands, arg)
	}
	// Selectors may precede the command group, but must belong to the final command.
	for _, name := range parsedFlags {
		if _, known := ghFlag(name, group, verb); !known {
			return true, "unknown gh option"
		}
	}
	if !ghReadVerb(group, verb) {
		return true, "gh operation is not a verified read"
	}
	maxOperands := 1
	if verb == "status" || (verb == "list" && group != "repo") {
		maxOperands = 0
	}
	if len(operands) > maxOperands || (group == "issue" && verb == "view" && len(operands) != 1) {
		return true, "unsupported gh operands"
	}
	// PR and issue operands may also be URLs or branch names; repo operands may
	// name a host. Only numbers, a bare OWNER for repo list and a bare
	// OWNER/REPO for repo view are supported.
	for _, operand := range operands {
		switch group {
		case "pr", "issue":
			if !ghNumber(operand) {
				return true, "unsupported gh operands"
			}
		case "repo":
			if verb == "list" && !ghNameSegment(operand, false) {
				return true, "unsupported gh operands"
			}
			if verb == "view" && !ghRepoName(operand) {
				return true, "unsupported gh operands"
			}
		case "release":
			// Conservative: refuse URL- and scheme-like tags.
			if strings.Contains(operand, ":") {
				return true, "unsupported gh operands"
			}
		}
	}
	return false, "verified gh " + group + " " + verb
}

// ghNumber accepts a PR or issue number, optionally prefixed with `#`.
func ghNumber(s string) bool {
	s = strings.TrimPrefix(s, "#")
	if s == "" || len(s) > 10 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ghRepoName accepts only a bare OWNER/REPO selector. Anything gh could read as
// HOST/OWNER/REPO, a URL or an SSH remote is refused.
func ghRepoName(s string) bool {
	owner, repo, ok := strings.Cut(s, "/")
	return ok && ghNameSegment(owner, false) && ghNameSegment(repo, true)
}

func ghNameSegment(s string, repo bool) bool {
	if s == "" || len(s) > 100 || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-':
		case c == '_', repo && c == '.':
		default:
			return false
		}
	}
	return true
}
