package engine

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
)

// EvalCondition evaluates a condition tree against a flattened field
// map. Returns true if the rule should fire (apply its Effect).
func EvalCondition(cond domain.Condition, fields map[string]interface{}) bool {
	fired, _ := EvalConditionWithDetail(cond, fields)
	return fired
}

// EvalConditionWithDetail is the same as EvalCondition but also
// returns a short diagnostic string describing WHY the rule fired
// (e.g. "sql_classify: postgres parse: unclosed block comment").
// Used by the evaluator to populate RuleResult.Details so operators
// can see classifier-level reasons in the audit chain.
func EvalConditionWithDetail(cond domain.Condition, fields map[string]interface{}) (bool, string) {
	return evalCondition(cond, fields, false)
}

// evalCondition evaluates cond. negated is true under an odd number of
// `not` branches. An ordering comparison that cannot be made (a value that is
// not a finite number) then reads as false, so the `not` around it is true
// and the rule still fires.
func evalCondition(cond domain.Condition, fields map[string]interface{}, negated bool) (bool, string) {
	// Branch: AND. When the AND fires (all subs true) carry through
	// the most informative detail from any sub — the operator wants to
	// see WHY the sql_classify leaf fired, not silence because the
	// outer eq matched first.
	if len(cond.And) > 0 {
		var firstDetail string
		for _, sub := range cond.And {
			fired, detail := evalCondition(sub, fields, negated)
			if !fired {
				return false, detail
			}
			if firstDetail == "" && detail != "" {
				firstDetail = detail
			}
		}
		return true, firstDetail
	}

	// Branch: OR
	if len(cond.Or) > 0 {
		var details []string
		for _, sub := range cond.Or {
			fired, detail := evalCondition(sub, fields, negated)
			if fired {
				return true, detail
			}
			if detail != "" {
				details = append(details, detail)
			}
		}
		return false, strings.Join(details, "; ")
	}

	// Branch: NOT
	if cond.Not != nil {
		fired, _ := evalCondition(*cond.Not, fields, !negated)
		return !fired, ""
	}

	// Leaf: SQL-classify — surfaces classifier diagnostics so
	// operators can see "postgres parse: unclosed block comment"
	// in the audit chain.
	if cond.SQLClassify != nil {
		return evalSQLClassifyWithDetail(cond.SQLClassify, fields)
	}

	if cond.PathClassify != nil {
		return evalPathClassify(cond.PathClassify, fields), ""
	}

	if cond.CommandClassify != nil {
		return evalCommandClassify(cond.CommandClassify, fields)
	}

	if cond.ShellClassify != nil {
		return evalShellClassify(cond.ShellClassify, fields), ""
	}

	if cond.LLMClassify != nil {
		return evalLLMClassifyWithDetail(cond.LLMClassify, fields)
	}

	if cond.WriteClassify != nil {
		return evalWriteClassifyWithDetail(cond.WriteClassify, fields)
	}

	if cond.ReadClassify != nil {
		return evalReadClassifyWithDetail(cond.ReadClassify, fields)
	}

	if cond.SecretClassify != nil {
		return evalSecretClassifyWithDetail(cond.SecretClassify, fields)
	}

	if cond.HTTPClassify != nil {
		return evalHTTPClassifyWithDetail(cond.HTTPClassify, fields)
	}

	if !cond.IsLeaf() {
		return true, "" // empty condition matches everything
	}

	matched := evalLeaf(cond.Field, cond.Operator, cond.Value, fields, negated)
	if matched && cond.Field == "reversibility" {
		return true, reversibilityDetail(fields)
	}
	return matched, ""
}

// reversibilityReasonKey holds, in the field map, the part of the call that
// set its reversibility class (ExplainReversibility). The NUL byte keeps it
// out of reach of a policy field name.
const reversibilityReasonKey = "\x00reversibility_reason"

// reversibilityDetail is the detail of a matched reversibility leaf: the
// class and what in the call set it. For the two classes the floor
// escalates only together with a risk, the risk comes first: it is what the
// rule protects (the URL a later push uses, a file outside the working
// directory, data sent over the network), and the class says only that the
// classifier could not show the call to be harmless.
func reversibilityDetail(fields map[string]interface{}) string {
	ensureReversibility(fields, false)
	class, _ := fields["reversibility"].(string)
	why, _ := fields[reversibilityReasonKey].(string)
	detail := ""
	switch {
	case why == "":
		return ""
	case class == string(Unknown):
		detail = "reversibility cannot be established: " + why
	default:
		detail = "classified " + class + ": " + why
	}
	if class == string(Unknown) || class == string(Recoverable) {
		ensureReversibility(fields, true)
		if risk, _ := fields["reversibility_risk"].(string); risk != "" && risk != RiskNone {
			lead := "risk " + risk
			if riskWhy, _ := fields[reversibilityRiskReasonKey].(string); riskWhy != "" {
				lead += ": " + riskWhy
			}
			detail = lead + "; " + detail
		}
	}
	return detail
}

// evalSQLClassify is the bool-only wrapper for callers that don't
// care about diagnostic detail (existing tests). Prefer
// evalSQLClassifyWithDetail in the evaluator hot path so the audit
// chain sees the WHY.
func evalSQLClassify(s *domain.SQLClassify, fields map[string]interface{}) bool {
	fired, _ := evalSQLClassifyWithDetail(s, fields)
	return fired
}

// evalSQLClassifyWithDetail returns (fired, reason).
//
// fired: true when the SQL at fields[s.Field] violates any Require
// predicate OR the classifier cannot make a confident judgement.
//
// reason: short human-readable explanation surfaced through
// RuleResult.Details. Always populated when fired=true; empty when
// the rule passes.
func evalSQLClassifyWithDetail(s *domain.SQLClassify, fields map[string]interface{}) (bool, string) {
	raw, ok := resolveField(s.Field, fields)
	if !ok {
		return true, fmt.Sprintf("sql_classify field %q missing", s.Field)
	}
	sql, ok := raw.(string)
	if !ok {
		return true, fmt.Sprintf("sql_classify field %q is not a string (%T)", s.Field, raw)
	}
	cl, err := sqlguard.Classify(s.Dialect, sql)
	if err != nil {
		return true, fmt.Sprintf("sql_classify(%s): %v", s.Dialect, err)
	}

	if len(s.Require.DeniedTopLevelKinds) > 0 {
		for _, k := range cl.TopLevelKinds {
			ku := strings.ToUpper(string(k))
			for _, d := range s.Require.DeniedTopLevelKinds {
				if strings.EqualFold(d, ku) {
					return true, fmt.Sprintf("sql_classify: top-level %s is in denied set", ku)
				}
			}
		}
	}
	if len(s.Require.TopLevelKinds) > 0 {
		if cl.StmtCount != 1 || len(cl.TopLevelKinds) != 1 {
			return true, fmt.Sprintf("sql_classify: multi-stmt input (%d statements) not permitted", cl.StmtCount)
		}
		want := strings.ToUpper(string(cl.TopLevelKinds[0]))
		permitted := false
		for _, k := range s.Require.TopLevelKinds {
			if strings.EqualFold(k, want) {
				permitted = true
				break
			}
		}
		if !permitted {
			return true, fmt.Sprintf("sql_classify: top-level %s not in %v", want, s.Require.TopLevelKinds)
		}
		if cl.MutatesViaCTE && allReadOnlyKinds(s.Require.TopLevelKinds) {
			return true, "sql_classify: SELECT with modifying CTE (INSERT/UPDATE/DELETE/MERGE in WITH clause)"
		}
	}
	if s.Require.NoDynamicSQL && cl.UsesDynamicSQL {
		return true, "sql_classify: dynamic SQL (DO/EXECUTE/CALL/PREPARE) not permitted"
	}
	if s.Require.NoProgramExec && cl.UsesProgram {
		return true, "sql_classify: program-exec primitive (COPY FROM PROGRAM, xp_cmdshell, ...) not permitted"
	}
	if fn, bad := cl.HasDisallowedFunction(s.Require.AllowedFunctions); bad {
		return true, fmt.Sprintf("sql_classify: function %q not in allowed_functions", fn)
	}
	if s.Require.NoFunctions && len(cl.Functions) > 0 {
		return true, fmt.Sprintf("sql_classify: function call(s) %v present, no_functions=true", cl.Functions)
	}

	if t, bad := cl.HasDeniedTable(s.Require.DeniedTables); bad {
		return true, fmt.Sprintf("sql_classify: table %q matches denied_tables prefix", t)
	}
	if t, bad := cl.HasTableOutsideAllowed(s.Require.AllowedTables); bad {
		return true, fmt.Sprintf("sql_classify: table %q is not in allowed_tables", t)
	}

	if len(s.Require.DeniedFunctionClasses) > 0 || len(s.Require.AllowedFunctionClasses) > 0 {
		reg := sqlguard.CurrentRegistry()
		if reg == nil {
			return true, "sql_classify: function-class predicate set but no tools.yaml registry loaded"
		}
		for _, fn := range cl.Functions {
			for _, deniedClass := range s.Require.DeniedFunctionClasses {
				if reg.FunctionInClass(fn, deniedClass) {
					return true, fmt.Sprintf("sql_classify: function %q is in denied class %q", fn, deniedClass)
				}
			}
		}
		if len(s.Require.AllowedFunctionClasses) > 0 {
			for _, fn := range cl.Functions {
				ok := false
				for _, allowedClass := range s.Require.AllowedFunctionClasses {
					if reg.FunctionInClass(fn, allowedClass) {
						ok = true
						break
					}
				}
				if !ok {
					return true, fmt.Sprintf("sql_classify: function %q is in no allowed class", fn)
				}
			}
		}
	}

	return false, ""
}

// allReadOnlyKinds reports whether every kind in the require list is a
// read-only statement type. Used by evalSQLClassify to decide whether
// the MutatesViaCTE flag should be treated as a violation.
func allReadOnlyKinds(kinds []string) bool {
	for _, k := range kinds {
		switch strings.ToUpper(k) {
		case "SELECT":
			// read-only
		default:
			return false
		}
	}
	return true
}

// evalLeaf evaluates a single field comparison. negated is the polarity
// evalCondition passes down.
func evalLeaf(field string, op domain.Operator, value interface{}, fields map[string]interface{}, negated bool) bool {
	fieldVal, exists := resolveField(field, fields)

	// Presence operator is decided purely by existence. value=true fires
	// when the field is present; value=false fires when it is absent.
	// A missing/non-bool value defaults to "must exist" (the common case:
	// `operator: exists` with no value means "field must be present").
	if op == domain.OpExists {
		want := true
		if b, ok := value.(bool); ok {
			want = b
		}
		return exists == want
	}

	if !exists {
		// Negative operators fail CLOSED on a missing field: an absent
		// value is trivially "not in the list" / "does not contain X",
		// so a deny rule fires instead of silently allowing. Positive
		// operators keep the historical no-fire-on-missing behaviour.
		switch op {
		case domain.OpNotIn, domain.OpNotContains:
			return true
		default:
			return false
		}
	}

	switch op {
	case domain.OpEq:
		return compareEq(fieldVal, value)
	case domain.OpNeq:
		return !compareEq(fieldVal, value)
	case domain.OpGt:
		cmp, ok := compareNumeric(fieldVal, value)
		if !ok {
			return !negated
		}
		return cmp > 0
	case domain.OpGte:
		cmp, ok := compareNumeric(fieldVal, value)
		if !ok {
			return !negated
		}
		return cmp >= 0
	case domain.OpLt:
		cmp, ok := compareNumeric(fieldVal, value)
		if !ok {
			return !negated
		}
		return cmp < 0
	case domain.OpLte:
		cmp, ok := compareNumeric(fieldVal, value)
		if !ok {
			return !negated
		}
		return cmp <= 0
	case domain.OpIn:
		return compareIn(fieldVal, value)
	case domain.OpNotIn:
		return !compareIn(fieldVal, value)
	case domain.OpContains:
		return compareContains(fieldVal, value)
	case domain.OpNotContains:
		return !compareContains(fieldVal, value)
	case domain.OpStartsWith:
		return compareAffix(fieldVal, value, true)
	case domain.OpEndsWith:
		return compareAffix(fieldVal, value, false)
	case domain.OpRegex:
		return compareRegex(fieldVal, value)
	case domain.OpGtField:
		// Compare fieldVal > value of another field
		otherField, ok := value.(string)
		if !ok {
			return false
		}
		otherVal, exists := resolveField(otherField, fields)
		if !exists {
			return false
		}
		cmp, ok := compareNumeric(fieldVal, otherVal)
		if !ok {
			return !negated
		}
		return cmp > 0
	case domain.OpLtField:
		otherField, ok := value.(string)
		if !ok {
			return false
		}
		otherVal, exists := resolveField(otherField, fields)
		if !exists {
			return false
		}
		cmp, ok := compareNumeric(fieldVal, otherVal)
		if !ok {
			return !negated
		}
		return cmp < 0
	default:
		return false
	}
}

// resolveField resolves a dot-notation field path against the fields map.
func resolveField(path string, fields map[string]interface{}) (interface{}, bool) {
	if strings.HasPrefix(path, "reversibility") {
		ensureReversibility(fields, strings.HasPrefix(path, "reversibility_risk"))
	}
	// Try exact match first
	if v, ok := fields[path]; ok {
		return v, true
	}

	// Try dot-notation traversal
	parts := strings.Split(path, ".")
	var current interface{} = fields
	for _, part := range parts {
		switch m := current.(type) {
		case map[string]interface{}:
			v, ok := m[part]
			if !ok {
				return resolveFlatPrefix(path, fields)
			}
			current = v
		default:
			return nil, false
		}
	}
	return current, true
}

// resolveFlatPrefix resolves a path under a flattened key: FlattenEnvelope
// stores each parameter as one key ("parameters.publish_scan"), so the path
// "parameters.publish_scan.status" has no key of its own and no root map to
// walk from. It walks the rest of the path inside the value of the longest
// key that is a prefix of the path. A path that has a key of its own is
// resolved before this runs, so the paths existing policies use resolve as
// before. The publish-content scan of `tg hook` uses it: the hook writes a
// map under parameters.publish_scan and coding_agent_secret_egress.yaml
// matches on its status.
func resolveFlatPrefix(path string, fields map[string]interface{}) (interface{}, bool) {
	parts := strings.Split(path, ".")
	for n := len(parts) - 1; n >= 1; n-- {
		v, ok := fields[strings.Join(parts[:n], ".")]
		if !ok {
			continue
		}
		for _, part := range parts[n:] {
			m, isMap := v.(map[string]interface{})
			if !isMap {
				return nil, false
			}
			if v, ok = m[part]; !ok {
				return nil, false
			}
		}
		return v, true
	}
	return nil, false
}

// compareEq checks equality with type coercion.
func compareEq(a, b interface{}) bool {
	// Normalize both to comparable types
	// Infinities stay numbers here: "Inf" equals "Infinity", and NaN equals
	// nothing. Only the ordering operators reject them (compareNumeric).
	an := parseFloat64(a)
	bn := parseFloat64(b)
	if an != nil && bn != nil {
		return *an == *bn
	}

	as := fmt.Sprintf("%v", a)
	bs := fmt.Sprintf("%v", b)
	return as == bs
}

// compareNumeric returns the sign of a-b and ok=false when either side is
// not a finite number. Relational operators treat ok=false as fail-CLOSED
// (the rule fires, under `not` as well) so a threshold rule on a
// malformed/coerced value does not silently pass.
func compareNumeric(a, b interface{}) (int, bool) {
	an := toFloat64(a)
	bn := toFloat64(b)
	if an == nil || bn == nil {
		return 0, false
	}
	if *an < *bn {
		return -1, true
	}
	if *an > *bn {
		return 1, true
	}
	return 0, true
}

// compareIn checks if the field value is in a list.
func compareIn(fieldVal, listVal interface{}) bool {
	var list []interface{}
	switch v := listVal.(type) {
	case []interface{}:
		list = v
	case []string:
		for _, s := range v {
			list = append(list, s)
		}
	case []int:
		for _, n := range v {
			list = append(list, n)
		}
	case []int64:
		for _, n := range v {
			list = append(list, n)
		}
	case []int32:
		for _, n := range v {
			list = append(list, n)
		}
	case []int16:
		for _, n := range v {
			list = append(list, n)
		}
	case []int8:
		for _, n := range v {
			list = append(list, n)
		}
	case []uint:
		for _, n := range v {
			list = append(list, n)
		}
	case []uint64:
		for _, n := range v {
			list = append(list, n)
		}
	case []uint32:
		for _, n := range v {
			list = append(list, n)
		}
	case []uint16:
		for _, n := range v {
			list = append(list, n)
		}
	case []uint8:
		for _, n := range v {
			list = append(list, n)
		}
	case []float64:
		for _, n := range v {
			list = append(list, n)
		}
	case []float32:
		for _, n := range v {
			list = append(list, n)
		}
	case string:
		// Try JSON array
		if err := json.Unmarshal([]byte(v), &list); err != nil {
			return false
		}
	default:
		return false
	}

	for _, item := range list {
		if compareEq(fieldVal, item) {
			return true
		}
	}
	return false
}

// compareContains checks if a string field contains the value.
func compareContains(fieldVal, value interface{}) bool {
	fs := fmt.Sprintf("%v", fieldVal)
	vs := fmt.Sprintf("%v", value)
	return strings.Contains(fs, vs)
}

// compareAffix checks a string prefix (starts_with) or suffix
// (ends_with). Both operands are stringified the same way compareContains
// does, so numeric fields compare by their decimal form.
func compareAffix(fieldVal, value interface{}, prefix bool) bool {
	fs := fmt.Sprintf("%v", fieldVal)
	vs := fmt.Sprintf("%v", value)
	if prefix {
		return strings.HasPrefix(fs, vs)
	}
	return strings.HasSuffix(fs, vs)
}

// compareRegex checks if a string field matches a regex. The compile
// goes through the process-global regexCache so the common case is a
// sync.Map.Load instead of a fresh Compile per evaluation.
func compareRegex(fieldVal, value interface{}) bool {
	fs := fmt.Sprintf("%v", fieldVal)
	pattern := fmt.Sprintf("%v", value)
	re, err := compiledRegex(pattern)
	if err != nil {
		return false
	}
	return re.MatchString(fs)
}

// toFloat64 is parseFloat64 without NaN and the infinities. An ordering
// comparison with NaN is always false, so a `gt` limit would let it pass.
func toFloat64(v interface{}) *float64 {
	f := parseFloat64(v)
	if f == nil || math.IsNaN(*f) || math.IsInf(*f, 0) {
		return nil
	}
	return f
}

// parseFloat64 converts a value to float64 if possible. The string "NaN" and
// the spellings of infinity convert too.
func parseFloat64(v interface{}) *float64 {
	var f float64
	switch n := v.(type) {
	case float64:
		f = n
	case float32:
		f = float64(n)
	case int:
		f = float64(n)
	case int64:
		f = float64(n)
	case int32:
		f = float64(n)
	case int16:
		f = float64(n)
	case int8:
		f = float64(n)
	case uint:
		f = float64(n)
	case uint64:
		f = float64(n)
	case uint32:
		f = float64(n)
	case uint16:
		f = float64(n)
	case uint8:
		f = float64(n)
	case json.Number:
		var err error
		f, err = n.Float64()
		if err != nil {
			return nil
		}
	case string:
		var err error
		f, err = strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err != nil {
			return nil
		}
	default:
		return nil
	}
	return &f
}

// FlattenEnvelope converts an ActionEnvelope into a flat field map for condition evaluation.
func FlattenEnvelope(env *domain.ActionEnvelope) map[string]interface{} {
	fields := flattenEnvelope(env)
	ensureReversibility(fields, true)
	return fields
}

// flattenEnvelope is FlattenEnvelope with the reversibility fields left
// pending: "reversibility" and "reversibility_risk" are computed the first
// time a condition reads them (see ensureReversibility). The risk runs the
// whole coding-agent shell guard over the command, so a policy set that never
// reads these fields does not pay for it on every call.
func flattenEnvelope(env *domain.ActionEnvelope) map[string]interface{} {
	fields := make(map[string]interface{})

	// Identity
	fields["envelope_id"] = env.EnvelopeID
	fields["agent_id"] = env.AgentID
	fields["session_id"] = env.SessionID
	fields["cwd"] = env.Cwd
	fields["org_id"] = env.OrgID
	fields["tool_name"] = env.ToolName
	fields["tool_group"] = env.ToolGroup

	// Reversibility class — a deterministic (no network / no LLM) signal
	// derived from the tool name/group and parameter shape. Exposed as the
	// "reversibility" leaf field so a policy can gate on it, e.g.
	// {field: reversibility, operator: eq, value: irreversible}. See
	// reversibility.go and policies/irreversibility_floor.yaml. It and
	// "reversibility_risk" are computed on first read.
	fields[pendingReversibilityKey] = &pendingReversibility{env: *env}

	// Extract amount from parameters. If the envelope sends a
	// malformed amount (`"amount": "abc"`, `"amount": {}`, negative
	// value, etc.), Amount() returns an error and we substitute a
	// sentinel that is larger than any plausible monetary cap. The
	// result: every `field: amount, operator: gt, value: <cap>` rule
	// fires, which is the fail-closed semantic. A hostile envelope
	// that tries to dodge an amount-cap by sending an unparseable
	// value now gets caught.
	amt, _ := EvaluatedAmount(env)
	fields["amount"] = amt

	// Parameters as nested map
	if env.Parameters != nil {
		if params, err := decodeObject(env.Parameters); err == nil {
			for k, v := range params {
				fields["parameters."+k] = v
			}
		}
	}

	// Agent metadata
	fields["agent_version"] = env.AgentVersion
	fields["framework"] = env.Framework
	fields["turn_number"] = env.TurnNumber
	fields["department"] = env.Department
	fields["tool_server"] = env.ToolServer

	// Verified context
	v := env.Context.Verified
	fields["context.verified.customer_tier"] = v.CustomerTier
	fields["context.verified.customer_account_age_days"] = v.CustomerAccountAgeDays
	fields["context.verified.customer_lifetime_value"] = v.CustomerLifetimeValue
	fields["context.verified.customer_order_count"] = v.CustomerOrderCount
	fields["context.verified.order_total"] = v.OrderTotal
	fields["context.verified.order_age_days"] = v.OrderAge
	fields["context.verified.order_currency"] = v.OrderCurrency
	fields["context.verified.customer_id"] = v.CustomerID
	fields["context.verified.order_id"] = v.OrderID
	fields["context.verified.order_item_count"] = v.OrderItemCount
	fields["context.verified.product_category"] = v.ProductCategory
	fields["context.verified.product_category_avg_price"] = v.ProductCategoryAvgPrice
	fields["context.verified.return_request_reason"] = v.ReturnRequestReason
	fields["context.verified.return_request_status"] = v.ReturnRequestStatus
	fields["context.verified.economic_value_impact"] = v.EconomicValueImpact
	fields["context.verified.rolling_24h_total"] = v.Rolling24hTotal
	fields["context.verified.rolling_24h_count"] = v.Rolling24hCount
	fields["context.verified.rolling_7d_total"] = v.Rolling7dTotal
	fields["context.verified.rolling_7d_count"] = v.Rolling7dCount

	if v.AgentBudget != nil {
		fields["context.verified.agent_budget.total_limit"] = v.AgentBudget.TotalLimit
		fields["context.verified.agent_budget.used_today"] = v.AgentBudget.UsedToday
		fields["context.verified.agent_budget.remaining"] = v.AgentBudget.Remaining
		fields["context.verified.agent_budget.transactions_today"] = v.AgentBudget.TransactionsToday
	}

	if v.AgentVelocity != nil {
		fields["context.verified.agent_velocity.monetary_count_1h"] = v.AgentVelocity.MonetaryCount1h
		fields["context.verified.agent_velocity.monetary_sum_1h"] = v.AgentVelocity.MonetarySum1h
		fields["context.verified.agent_velocity.monetary_count_24h"] = v.AgentVelocity.MonetaryCount24h
		fields["context.verified.agent_velocity.monetary_sum_24h"] = v.AgentVelocity.MonetarySum24h
		fields["context.verified.agent_velocity.token_count_1h"] = v.AgentVelocity.TokenCount1h
		fields["context.verified.agent_velocity.token_count_24h"] = v.AgentVelocity.TokenCount24h
		fields["context.verified.agent_velocity.llm_cost_usd_1h"] = v.AgentVelocity.LLMCostUSD1h
		fields["context.verified.agent_velocity.llm_cost_usd_24h"] = v.AgentVelocity.LLMCostUSD24h
	}

	if v.Justification != nil {
		fields["context.verified.justification.reason_code"] = v.Justification.ReasonCode
		fields["context.verified.justification.verified"] = v.Justification.Verified
		fields["context.verified.justification.verification_source"] = v.Justification.VerificationSource
		fields["context.verified.justification.verification_details"] = v.Justification.VerificationDetails
	}

	// Content classification (join once, reuse for aliases)
	contentCats := strings.Join(v.ContentCategories, ",")
	fields["context.verified.content_risk"] = v.ContentRisk
	fields["context.verified.content_categories"] = contentCats
	fields["context.verified.content_classifier_tier"] = v.ContentClassifierTier
	fields["content.risk_level"] = v.ContentRisk
	fields["content.categories"] = contentCats

	// Counter-agent classification (join once, reuse for aliases)
	counterCats := strings.Join(v.CounterAgentCategories, ",")
	fields["context.verified.counter_agent_risk"] = v.CounterAgentRisk
	fields["context.verified.counter_agent_categories"] = counterCats
	fields["counter_agent.risk"] = v.CounterAgentRisk
	fields["counter_agent.categories"] = counterCats
	fields["counter_agent.reasoning"] = v.CounterAgentReasoning

	// Session state
	s := env.Context.SessionState
	fields["context.session_state.cumulative_amount"] = s.CumulativeAmount
	fields["context.session_state.actions_in_session"] = s.ActionsInSession
	fields["context.session_state.escalations_in_session"] = s.EscalationsInSession
	fields["context.session_state.denied_in_session"] = s.DeniedInSession

	// Agent-supplied context (untrusted — used for flagging, not enforcement decisions)
	if env.Context.AgentSupplied != nil {
		if agentCtx, err := decodeObject(env.Context.AgentSupplied); err == nil {
			for k, val := range agentCtx {
				fields["context.agent_supplied."+k] = val
			}
		}
	}

	return fields
}

const (
	// AmountParseOK means the amount field parsed successfully. A missing
	// amount is a valid zero, matching ActionEnvelope.Amount's contract.
	AmountParseOK = "ok"
	// AmountParseInvalidFailClosed means evaluation substituted the sentinel
	// because the supplied amount was malformed, negative, or non-finite.
	AmountParseInvalidFailClosed = "invalid_fail_closed"
	invalidAmountSentinel        = 1e18
)

// EvaluatedAmount returns the exact float64 used by amount conditions plus a
// stable parse-status marker for audit provenance. Audit writers must call
// this helper instead of ActionEnvelope.Amount directly so the recorded value
// cannot diverge from FlattenEnvelope's fail-closed semantics.
func EvaluatedAmount(env *domain.ActionEnvelope) (float64, string) {
	amt, err := env.Amount()
	if err != nil {
		// One quintillion is above any legitimate monetary cap while remaining
		// finite and exactly serializable as a float64-backed JSON number.
		return invalidAmountSentinel, AmountParseInvalidFailClosed
	}
	return amt, AmountParseOK
}
