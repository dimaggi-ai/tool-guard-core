package engine

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
)

func parseFloat(s string) (float64, error) {
	return strconv.ParseFloat(strings.TrimSpace(s), 64)
}

// validateOperatorValue enforces operator/value-type compatibility at
// policy load time. The runtime evaluator silently returns false when
// types disagree (so a `gt` on a string allows everything); refusing
// at load surfaces fat-finger typos while the policy is still in
// source control.
func validateOperatorValue(op domain.Operator, value interface{}, ctx string) error {
	switch op {
	case domain.OpGt, domain.OpGte, domain.OpLt, domain.OpLte:
		// Finite numeric value required. We accept numbers directly and
		// strings that parse as a finite number (the runtime coerces both
		// via parseFloat64/toFloat64, which rejects NaN and ±Inf).
		switch v := value.(type) {
		case float64:
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return fmt.Errorf("%s: operator %q requires a finite numeric value, got %v", ctx, op, v)
			}
			return nil
		case float32:
			f := float64(v)
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return fmt.Errorf("%s: operator %q requires a finite numeric value, got %v", ctx, op, v)
			}
			return nil
		case int, int64, int32, int16, int8, uint, uint64, uint32, uint16, uint8:
			return nil
		case json.Number:
			f, err := v.Float64()
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				return fmt.Errorf("%s: operator %q requires a finite numeric value, got %q", ctx, op, v.String())
			}
			return nil
		case string:
			f, err := parseFloat(v)
			if err != nil {
				return fmt.Errorf("%s: operator %q requires a numeric value (or a string that parses as a number), got %q", ctx, op, v)
			}
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return fmt.Errorf("%s: operator %q requires a finite numeric value, got %q", ctx, op, v)
			}
			return nil
		case nil:
			return fmt.Errorf("%s: operator %q requires a numeric value, got nil", ctx, op)
		}
		return fmt.Errorf("%s: operator %q requires a numeric value, got %T", ctx, op, value)

	case domain.OpRegex:
		s, ok := value.(string)
		if !ok {
			return fmt.Errorf("%s: operator %q requires a string value, got %T", ctx, op, value)
		}
		if _, err := compiledRegex(s); err != nil {
			return fmt.Errorf("%s: regex value %q does not compile: %w", ctx, s, err)
		}
		return nil

	case domain.OpIn, domain.OpNotIn:
		switch value.(type) {
		case []interface{}, []string,
			[]int, []int64, []int32, []int16, []int8,
			[]uint, []uint64, []uint32, []uint16, []uint8,
			[]float64, []float32:
			return nil
		}
		return fmt.Errorf("%s: operator %q requires a list value, got %T", ctx, op, value)

	case domain.OpGtField, domain.OpLtField:
		if _, ok := value.(string); !ok {
			return fmt.Errorf("%s: operator %q requires the other field name as a string, got %T", ctx, op, value)
		}
		return nil

	case domain.OpContains, domain.OpNotContains, domain.OpStartsWith, domain.OpEndsWith:
		if _, ok := value.(string); !ok {
			return fmt.Errorf("%s: operator %q requires a string value, got %T", ctx, op, value)
		}
		return nil

	case domain.OpExists:
		// value is optional; when present it must be a bool (true=must
		// exist, false=must be absent). A non-bool is a fat-finger.
		switch value.(type) {
		case nil, bool:
			return nil
		}
		return fmt.Errorf("%s: operator %q requires a bool value (or none), got %T", ctx, op, value)
	}
	// Eq/Neq accept any typed value, but nil is almost always a typo
	// (`compareEq(x, nil)` will return false for every real envelope,
	// so the rule silently never fires). Refuse it at load. An operator
	// outside the known set would also evaluate to false at runtime
	// (fail-open for a deny rule) — refuse those too.
	switch op {
	case domain.OpEq, domain.OpNeq:
		if value == nil {
			return fmt.Errorf("%s: operator %q requires a typed value, got nil", ctx, op)
		}
	default:
		return fmt.Errorf("%s: unknown operator %q — the rule would silently never fire; refuse to load", ctx, op)
	}
	return nil
}

// ValidatePolicy walks a policy's rule conditions and surfaces shape
// errors that the engine would otherwise silently fail-open on:
//
//   - empty Condition node (no And/Or/Not/leaf/SQLClassify/PathClassify/
//     ShellClassify) — such a node returns true from EvalCondition and
//     the rule fires on every call, which a hostile YAML PR could
//     weaponise into a deny-all
//   - regex value that does not compile — compareRegex returns false
//     on bad pattern, so the rule never fires and the proxy silently
//     allows
//
// Run this at policy load time and refuse to install a policy that
// fails validation.
func ValidatePolicy(p *domain.Policy) error {
	seenRuleIDs := make(map[string]struct{}, len(p.Rules))
	for i := range p.Rules {
		if _, exists := seenRuleIDs[p.Rules[i].RuleID]; exists {
			return fmt.Errorf("policy %q: duplicate rule_id %q — rule identities must be unique within a policy", p.PolicyID, p.Rules[i].RuleID)
		}
		seenRuleIDs[p.Rules[i].RuleID] = struct{}{}

		switch p.Rules[i].Effect {
		case domain.EffectAllow, domain.EffectFlag, domain.EffectEscalate, domain.EffectDeny:
		default:
			return fmt.Errorf("policy %q: rule %q has unknown effect %q (must be one of allow|flag|escalate|deny) — refuse to load", p.PolicyID, p.Rules[i].RuleID, p.Rules[i].Effect)
		}
		if err := validateCondition(&p.Rules[i].Conditions, fmt.Sprintf("rule %q", p.Rules[i].RuleID), 0, false); err != nil {
			return fmt.Errorf("policy %q: %w", p.PolicyID, err)
		}
	}
	return nil
}

// ValidatePolicySet enforces identity invariants that cannot be checked one
// policy at a time. Evaluation provenance keys rules by
// (policy_id, version, rule_id); accepting the same policy identity twice
// makes citations and operator guidance ambiguous even when each file is
// individually valid.
func ValidatePolicySet(policies []domain.Policy) error {
	type policyIdentity struct {
		id      string
		version int
	}

	seen := make(map[policyIdentity]int, len(policies))
	for i := range policies {
		if err := ValidatePolicy(&policies[i]); err != nil {
			return err
		}
		identity := policyIdentity{id: policies[i].PolicyID, version: policies[i].Version}
		if first, exists := seen[identity]; exists {
			return fmt.Errorf("duplicate policy identity policy_id=%q version=%d at indexes %d and %d — policy identities must be unique within a loaded set", identity.id, identity.version, first, i)
		}
		seen[identity] = i
	}
	return nil
}

// maxConditionDepth bounds the recursion budget for validateCondition
// and (transitively) EvalCondition. Deeply nested AND/OR/NOT trees
// could otherwise exhaust the call stack on a hostile policy load.
const maxConditionDepth = 64

func validateCondition(c *domain.Condition, ctx string, depth int, underNot bool) error {
	if depth > maxConditionDepth {
		return fmt.Errorf("%s: condition tree deeper than %d nodes — refuse to load", ctx, maxConditionDepth)
	}

	hasAnd := len(c.And) > 0
	hasOr := len(c.Or) > 0
	hasNot := c.Not != nil
	hasLeaf := c.Field != "" && c.Operator != ""
	hasSQLClassify := c.SQLClassify != nil
	hasPathClassify := c.PathClassify != nil
	hasCommandClassify := c.CommandClassify != nil
	hasShellClassify := c.ShellClassify != nil
	hasLLMClassify := c.LLMClassify != nil
	hasWriteClassify := c.WriteClassify != nil
	hasReadClassify := c.ReadClassify != nil
	hasHTTPClassify := c.HTTPClassify != nil
	hasSecretClassify := c.SecretClassify != nil

	populated := 0
	for _, b := range []bool{hasAnd, hasOr, hasNot, hasLeaf, hasSQLClassify, hasPathClassify, hasCommandClassify, hasShellClassify, hasLLMClassify, hasWriteClassify, hasReadClassify, hasHTTPClassify, hasSecretClassify} {
		if b {
			populated++
		}
	}
	if populated == 0 {
		return fmt.Errorf("%s: empty condition (no and/or/not/leaf/sql_classify/path_classify/command_classify/shell_classify/llm_classify/write_classify/read_classify/http_classify/secret_classify) — would match every call; refuse to load", ctx)
	}
	// Exactly one form should be set on a single node. Mixed nodes
	// silently drop everything but the first branch in EvalCondition.
	if populated > 1 {
		return fmt.Errorf("%s: condition has multiple populated forms — exactly one of {and, or, not, leaf, sql_classify, path_classify, command_classify, shell_classify, llm_classify, write_classify, read_classify, http_classify, secret_classify} must be set", ctx)
	}

	// A classifier leaf is deliberately fail-CLOSED: on a parse error,
	// missing/non-string field, model timeout, or low confidence it fires
	// (returns true) so a deny rule trips. Negating one with `not:` inverts
	// that into fail-OPEN — the malformed/adversarial input that the
	// classifier exists to catch is then treated as "did not match" and
	// allowed through. Refuse any classifier that sits under a not: node
	// (directly or transitively); express the allow-set positively instead
	// (e.g. require.top_level_kinds) so the fail-closed direction is kept.
	if underNot && (hasSQLClassify || hasPathClassify || hasCommandClassify || hasShellClassify || hasLLMClassify || hasWriteClassify || hasReadClassify || hasHTTPClassify || hasSecretClassify) {
		return fmt.Errorf("%s: a classifier leaf (sql_classify/path_classify/command_classify/shell_classify/llm_classify/write_classify/read_classify/http_classify/secret_classify) may not appear under a not: node — negating a fail-closed classifier turns it fail-OPEN; express the allowed set positively instead of negating the denied set", ctx)
	}

	if hasSQLClassify {
		if err := validateSQLClassify(c.SQLClassify); err != nil {
			return fmt.Errorf("%s/sql_classify: %w", ctx, err)
		}
	}

	if hasHTTPClassify {
		if err := validateHTTPClassify(c.HTTPClassify); err != nil {
			return fmt.Errorf("%s/http_classify: %w", ctx, err)
		}
	}

	if hasSecretClassify {
		if err := validateSecretClassify(c.SecretClassify); err != nil {
			return fmt.Errorf("%s/secret_classify: %w", ctx, err)
		}
	}

	// LLMClassify: require a prompt_field and at least one forbidden
	// label — an empty forbidden list means the classifier always
	// returns "safe" which is the no-op rule the validator already
	// guards against above. Also catch the family of label-shape
	// footguns that would silently break the classifier:
	//   - "safe" as a forbidden label → classifier short-circuits
	//     on "safe" so the rule never fires (silent allow-all)
	//   - duplicate labels → no harm but inflate the system prompt
	//   - labels with commas / newlines → string-joined into the
	//     system prompt, corrupting the closed-set ("x, safe" injects
	//     `safe` into the bucket list)
	//   - labels with control chars / quotes → could break JSON
	//     formatting in the system prompt template
	//   - whitespace-only labels → silent no-op
	//   - upper-bound: prompt size blows up with thousands of labels
	if hasLLMClassify {
		if c.LLMClassify.PromptField == "" {
			return fmt.Errorf("%s/llm_classify: prompt_field is required", ctx)
		}
		switch c.LLMClassify.Backend {
		case "", domain.LLMBackendOllama:
		case domain.LLMBackendSystemOne:
			// The endpoint and key come from the operator environment;
			// a policy-supplied URL would let a policy author redirect
			// the bearer key. System One takes text state only.
			if c.LLMClassify.OllamaURL != "" {
				return fmt.Errorf("%s/llm_classify: ollama_url is not used by backend %q; set TYPESAFE_BASE_URL in the operator environment instead", ctx, domain.LLMBackendSystemOne)
			}
			if c.LLMClassify.ImageURLField != "" {
				return fmt.Errorf("%s/llm_classify: image_url_field is not supported by backend %q (text only)", ctx, domain.LLMBackendSystemOne)
			}
		default:
			return fmt.Errorf("%s/llm_classify: unknown backend %q (want %q or %q)", ctx, c.LLMClassify.Backend, domain.LLMBackendOllama, domain.LLMBackendSystemOne)
		}
		if c.LLMClassify.OllamaURL != "" {
			if err := validateOllamaURL(c.LLMClassify.OllamaURL); err != nil {
				return fmt.Errorf("%s/llm_classify/ollama_url: %w", ctx, err)
			}
		}
		if c.LLMClassify.TimeoutSeconds < 0 || c.LLMClassify.TimeoutSeconds > 120 {
			return fmt.Errorf("%s/llm_classify: timeout_seconds must be in [0, 120] (got %d)", ctx, c.LLMClassify.TimeoutSeconds)
		}
		if len(c.LLMClassify.Forbidden) == 0 {
			return fmt.Errorf("%s/llm_classify: forbidden list must contain at least one label (else the rule never fires)", ctx)
		}
		if len(c.LLMClassify.Forbidden) > 64 {
			return fmt.Errorf("%s/llm_classify: forbidden list must have ≤64 labels (got %d)", ctx, len(c.LLMClassify.Forbidden))
		}
		seen := map[string]bool{}
		for i, lbl := range c.LLMClassify.Forbidden {
			normalised := strings.ToLower(strings.TrimSpace(lbl))
			if normalised == "" {
				return fmt.Errorf("%s/llm_classify: forbidden[%d] is whitespace-only", ctx, i)
			}
			if normalised == "safe" {
				return fmt.Errorf("%s/llm_classify: forbidden[%d] is %q — the classifier reserves that label for the negative class; the rule would silently never fire", ctx, i, lbl)
			}
			if normalised == "model_refused" || normalised == "ambiguous" || normalised == "unknown_label" || normalised == "error" {
				return fmt.Errorf("%s/llm_classify: forbidden[%d] uses reserved label %q", ctx, i, lbl)
			}
			if strings.ContainsAny(lbl, ",\n\r\"\t") {
				return fmt.Errorf("%s/llm_classify: forbidden[%d] %q contains a disallowed character (comma / newline / quote / tab)", ctx, i, lbl)
			}
			if seen[normalised] {
				return fmt.Errorf("%s/llm_classify: forbidden[%d] %q is a duplicate label", ctx, i, lbl)
			}
			seen[normalised] = true
		}
	}

	// Recurse into branches.
	for i := range c.And {
		if err := validateCondition(&c.And[i], fmt.Sprintf("%s/and[%d]", ctx, i), depth+1, underNot); err != nil {
			return err
		}
	}
	for i := range c.Or {
		if err := validateCondition(&c.Or[i], fmt.Sprintf("%s/or[%d]", ctx, i), depth+1, underNot); err != nil {
			return err
		}
	}
	if c.Not != nil {
		if err := validateCondition(c.Not, fmt.Sprintf("%s/not", ctx), depth+1, true); err != nil {
			return err
		}
	}

	// Leaf: validate operator/value type compatibility.
	// gt/gte/lt/lte require a numeric value (or a field reference for
	// gt_field/lt_field). regex requires a string. in requires a slice.
	// Bad types here silently allow at runtime — we refuse at load.
	if hasLeaf {
		if err := validateOperatorValue(c.Operator, c.Value, ctx); err != nil {
			return err
		}
	}

	if hasCommandClassify {
		if strings.TrimSpace(c.CommandClassify.Field) == "" || !validCommandProfile(c.CommandClassify.Profile) {
			return fmt.Errorf("%s/command_classify: field is required and profile must be gh_read, coding_agent_deny, coding_agent_ask, env_egress, credential_egress or credential_egress_hidden", ctx)
		}
	}

	// ShellClassify: validate each deny-pattern regex compiles +
	// cap the ** wildcards in argv path lists.
	if hasShellClassify {
		for _, pat := range c.ShellClassify.Require.ArgvDenyPatterns {
			if _, err := compiledRegex(pat); err != nil {
				return fmt.Errorf("%s/shell_classify: argv_deny_pattern %q does not compile: %w", ctx, pat, err)
			}
		}
		for _, prefix := range c.ShellClassify.Require.DeniedArgvPaths {
			if err := capWildcardCount(prefix); err != nil {
				return fmt.Errorf("%s/shell_classify/denied_argv_paths: %w", ctx, err)
			}
		}
	}

	// PathClassify: cap ** wildcards in denied + allowed prefix lists.
	// matchSegments recursion is O(N^k) where k is the ** count; limit
	// to 2 ** per pattern so a hostile policy can't pin a CPU.
	if hasPathClassify {
		for _, list := range [][]string{
			c.PathClassify.Require.DeniedCanonicalPrefixes,
			c.PathClassify.Require.AllowedCanonicalPrefixes,
		} {
			for _, prefix := range list {
				if err := capWildcardCount(prefix); err != nil {
					return fmt.Errorf("%s/path_classify: %w", ctx, err)
				}
			}
		}
	}

	// WriteClassify: cap ** wildcards in the path-prefix lists (same
	// O(N^k) match cost as path_classify) and refuse a denied_content_regex
	// that does not compile — a bad pattern fires the rule at eval time
	// (fail-closed), which is safe but surfaces as an opaque per-call deny
	// instead of a clear load error.
	if hasWriteClassify {
		req := c.WriteClassify.Require
		for _, list := range [][]string{req.AllowedPathPrefixes, req.DeniedPathPrefixes} {
			for _, prefix := range list {
				// A blank/whitespace-only entry is silently dropped by
				// expandPrefixes at eval time — harmless for a denied-prefix
				// list, but for an allowed-prefix list it can silently empty
				// the whole list, which disables the allow-list gate entirely
				// (treated as "unset" instead of "misconfigured"). Reject it
				// at load time so a typo'd blank entry surfaces as a clear
				// error, not a policy that silently stops restricting writes.
				if strings.TrimSpace(prefix) == "" {
					return fmt.Errorf("%s/write_classify: a path prefix entry is blank/whitespace-only — remove it, or replace it with an explicit prefix", ctx)
				}
				if err := capWildcardCount(prefix); err != nil {
					return fmt.Errorf("%s/write_classify: %w", ctx, err)
				}
			}
		}
		for _, pat := range req.DeniedContentRegex {
			if _, err := compiledRegex(pat); err != nil {
				return fmt.Errorf("%s/write_classify: denied_content_regex %q does not compile: %w", ctx, pat, err)
			}
		}
		if req.MaxBytes < 0 {
			return fmt.Errorf("%s/write_classify: max_bytes must be ≥ 0 (got %d)", ctx, req.MaxBytes)
		}
	}

	// ReadClassify: same path-prefix hygiene as write_classify (a blank entry
	// silently disables an allow-list; "**" is O(N^k) at match time). A read
	// leaf has no content predicates — reading never writes.
	if hasReadClassify {
		req := c.ReadClassify.Require
		for _, list := range [][]string{req.AllowedPathPrefixes, req.DeniedPathPrefixes, req.ShellAllowedPathPrefixes} {
			for _, prefix := range list {
				if strings.TrimSpace(prefix) == "" {
					return fmt.Errorf("%s/read_classify: a path prefix entry is blank/whitespace-only — remove it, or replace it with an explicit prefix", ctx)
				}
				if err := capWildcardCount(prefix); err != nil {
					return fmt.Errorf("%s/read_classify: %w", ctx, err)
				}
			}
		}
		if len(req.AllowedPathPrefixes) == 0 && len(req.DeniedPathPrefixes) == 0 && len(req.ShellAllowedPathPrefixes) == 0 {
			return fmt.Errorf("%s/read_classify: no path predicate set — the leaf would fire on every read it is scoped to or none; give allowed_path_prefixes, denied_path_prefixes, shell_allowed_path_prefixes, or any combination", ctx)
		}
	}

	return nil
}

// validateSQLClassify rejects misconfigured sql_classify leaves at policy load
// time: missing field, unknown dialect, or an empty require block that would
// evaluate to a silent no-op.
func validateSQLClassify(s *domain.SQLClassify) error {
	if strings.TrimSpace(s.Field) == "" {
		return fmt.Errorf("field is required")
	}
	dialect := strings.ToLower(strings.TrimSpace(s.Dialect))
	if dialect == "" {
		return fmt.Errorf("dialect is required")
	}
	switch dialect {
	case "postgres", "mysql", "sqlite", "mssql":
	default:
		if !slices.Contains(sqlguard.Dialects(), dialect) {
			return fmt.Errorf("unknown dialect %q (must be one of postgres|mysql|sqlite|mssql)", s.Dialect)
		}
	}
	req := s.Require
	hasReq := len(req.TopLevelKinds) > 0 ||
		len(req.DeniedTopLevelKinds) > 0 ||
		req.NoDynamicSQL ||
		req.NoProgramExec ||
		len(req.AllowedFunctions) > 0 ||
		req.NoFunctions ||
		len(req.DeniedFunctionClasses) > 0 ||
		len(req.AllowedFunctionClasses) > 0 ||
		len(req.DeniedTables) > 0 ||
		len(req.AllowedTables) > 0
	if !hasReq {
		return fmt.Errorf("require must set at least one predicate")
	}
	return nil
}

// validateHTTPClassify rejects misconfigured http_classify leaves at policy
// load time: an empty require block (silent no-op) or out-of-range TCP ports.
func validateHTTPClassify(h *domain.HTTPClassify) error {
	req := h.Require
	hasReq := len(req.AllowedHosts) > 0 ||
		len(req.DeniedHosts) > 0 ||
		len(req.AllowedSchemes) > 0 ||
		len(req.AllowedMethods) > 0 ||
		len(req.DeniedMethods) > 0 ||
		len(req.AllowedPorts) > 0 ||
		len(req.DeniedPorts) > 0
	if !hasReq {
		return fmt.Errorf("require must set at least one predicate")
	}
	for _, p := range req.AllowedPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("allowed_ports entry %d must be between 1 and 65535", p)
		}
	}
	for _, p := range req.DeniedPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("denied_ports entry %d must be between 1 and 65535", p)
		}
	}
	return nil
}

// validateOllamaURL rejects malformed ollama_url values at policy load time.
// Unlike image fetches (which use llmguard.SafeFetchClient to block private
// IPs), Ollama endpoints are operator-configured inference servers that
// commonly live on localhost or a private LAN; this check enforces URL syntax
// (http/https scheme, non-empty host, no userinfo, no opaque form, no control
// characters).
func validateOllamaURL(raw string) error {
	if raw == "" {
		return nil
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return fmt.Errorf("control character in URL not allowed")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("scheme must be http or https (got %q)", u.Scheme)
	}
	if u.Opaque != "" {
		return fmt.Errorf("opaque URL not allowed")
	}
	if u.User != nil {
		return fmt.Errorf("userinfo in URL not allowed")
	}
	if u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("host is required")
	}
	return nil
}

const maxDeepGlobsPerPattern = 2

// capWildcardCount refuses prefixes with too many ** segments.
// O(N^k) match recursion means each extra ** multiplies worst-case
// CPU per request, so we bound it at load time.
func capWildcardCount(prefix string) error {
	count := 0
	for _, seg := range strings.Split(prefix, "/") {
		if seg == "**" {
			count++
		}
	}
	if count > maxDeepGlobsPerPattern {
		return fmt.Errorf("prefix %q has %d ** wildcards; max allowed is %d (each multiplies worst-case match recursion)", prefix, count, maxDeepGlobsPerPattern)
	}
	return nil
}
