package api

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/audit"
	"gopkg.in/yaml.v3"
)

func loadContract(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("OpenAPI YAML is invalid: %v", err)
	}
	return doc
}

func asMap(t *testing.T, value any, where string) map[string]any {
	t.Helper()
	m, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("%s must be an object, got %T", where, value)
	}
	return m
}

func TestOpenAPI31StructureAndReferences(t *testing.T) {
	doc := loadContract(t)
	if doc["openapi"] != "3.1.0" {
		t.Fatalf("openapi=%v, want 3.1.0", doc["openapi"])
	}
	paths := asMap(t, doc["paths"], "paths")
	components := asMap(t, doc["components"], "components")
	seenIDs := map[string]string{}
	methods := map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true, "options": true, "head": true, "trace": true}
	for path, value := range paths {
		item := asMap(t, value, "paths."+path)
		for method, operationValue := range item {
			if !methods[method] {
				continue
			}
			operation := asMap(t, operationValue, path+" "+method)
			id, ok := operation["operationId"].(string)
			if !ok || id == "" {
				t.Errorf("%s %s has no operationId", method, path)
			} else if previous := seenIDs[id]; previous != "" {
				t.Errorf("duplicate operationId %q at %s and %s", id, previous, path)
			} else {
				seenIDs[id] = path
			}
			responses := asMap(t, operation["responses"], path+" responses")
			if len(responses) == 0 {
				t.Errorf("%s %s has no responses", method, path)
			}
		}
	}
	walkRefs(t, doc, components)
}

func TestEvaluationSchemasAllowOnlyDeclaredComposedProperties(t *testing.T) {
	doc := loadContract(t)
	components := asMap(t, doc["components"], "components")
	schemas := asMap(t, components["schemas"], "components.schemas")
	for _, name := range []string{"EvaluationResult", "CompletedEvaluation", "EscalatedEvaluation", "DeniedEvaluation"} {
		schema := asMap(t, schemas[name], "components.schemas."+name)
		if schema["unevaluatedProperties"] != false {
			t.Errorf("%s must close the composed schema with unevaluatedProperties:false", name)
		}
		allOf, ok := schema["allOf"].([]any)
		if !ok || len(allOf) == 0 {
			t.Fatalf("%s must compose EvaluationResultFields", name)
		}
		base := asMap(t, allOf[0], name+".allOf[0]")
		if base["$ref"] != "#/components/schemas/EvaluationResultFields" {
			t.Errorf("%s base ref=%v, want EvaluationResultFields", name, base["$ref"])
		}
	}
	base := asMap(t, schemas["EvaluationResultFields"], "components.schemas.EvaluationResultFields")
	if _, closedTooEarly := base["additionalProperties"]; closedTooEarly {
		t.Fatal("EvaluationResultFields must remain composable; close only the concrete schemas")
	}
	properties := asMap(t, base["properties"], "components.schemas.EvaluationResultFields.properties")
	appliedRules := asMap(t, properties["applied_rule_results"], "EvaluationResultFields.properties.applied_rule_results")
	if appliedRules["type"] != "array" {
		t.Errorf("applied_rule_results type=%v, want array", appliedRules["type"])
	}
	appliedItems := asMap(t, appliedRules["items"], "EvaluationResultFields.properties.applied_rule_results.items")
	if appliedItems["$ref"] != "#/components/schemas/RuleResult" {
		t.Errorf("applied_rule_results items ref=%v, want RuleResult", appliedItems["$ref"])
	}

	appliedCitation := asMap(t, properties["applied_primary_citation"], "EvaluationResultFields.properties.applied_primary_citation")
	allOf, ok := appliedCitation["allOf"].([]any)
	if !ok || len(allOf) != 1 {
		t.Fatalf("applied_primary_citation must compose exactly one Citation schema")
	}
	citationRef := asMap(t, allOf[0], "EvaluationResultFields.properties.applied_primary_citation.allOf[0]")
	if citationRef["$ref"] != "#/components/schemas/Citation" {
		t.Errorf("applied_primary_citation ref=%v, want Citation", citationRef["$ref"])
	}
}

func TestEvaluateResponseSchemasMatchStatus(t *testing.T) {
	doc := loadContract(t)
	evaluate := asMap(t, asMap(t, doc["paths"], "paths")["/evaluate"], "paths./evaluate")
	responses := asMap(t, asMap(t, evaluate["post"], "/evaluate.post")["responses"], "/evaluate.responses")
	for code, name := range map[string]string{
		"200": "CompletedEvaluation", "202": "EscalatedEvaluation", "403": "DeniedEvaluation",
		"429": "DeniedEvaluation", "500": "DeniedEvaluation", "503": "DeniedEvaluation",
	} {
		response := asMap(t, responses[code], code)
		content := asMap(t, response["content"], code+".content")
		media := asMap(t, content["application/json"], code+".application/json")
		if ref := asMap(t, media["schema"], code+".schema")["$ref"]; ref != "#/components/schemas/"+name {
			t.Errorf("/evaluate %s schema=%v, want %s", code, ref, name)
		}
	}

	schemas := asMap(t, asMap(t, doc["components"], "components")["schemas"], "components.schemas")
	variant := func(name string) map[string]any {
		schema := asMap(t, schemas[name], name)
		allOf, ok := schema["allOf"].([]any)
		if !ok || len(allOf) != 2 || schema["unevaluatedProperties"] != false {
			t.Fatalf("%s must be a closed two-part composition", name)
		}
		if ref := asMap(t, allOf[0], name+".allOf[0]")["$ref"]; ref != "#/components/schemas/EvaluationResultFields" {
			t.Fatalf("%s base ref=%v", name, ref)
		}
		return asMap(t, allOf[1], name+".allOf[1]")
	}

	// The proxy answers an escalation with 202, so 200 lists every other action.
	actions := map[any]bool{}
	for _, action := range asMap(t, schemas["ActionTaken"], "ActionTaken")["enum"].([]any) {
		actions[action] = action != "escalated"
	}
	completed := asMap(t, variant("CompletedEvaluation")["properties"], "CompletedEvaluation.properties")
	for _, action := range asMap(t, completed["action_taken"], "action_taken")["enum"].([]any) {
		if !actions[action] {
			t.Errorf("CompletedEvaluation allows action_taken %v", action)
		}
		delete(actions, action)
	}
	delete(actions, "escalated")
	if len(actions) != 0 {
		t.Errorf("CompletedEvaluation misses action_taken %v", actions)
	}

	denied := asMap(t, variant("DeniedEvaluation")["properties"], "DeniedEvaluation.properties")
	for _, field := range []string{"decision", "action_taken"} {
		if got := asMap(t, denied[field], field)["const"]; got != "denied" {
			t.Errorf("DeniedEvaluation.%s const=%v, want denied", field, got)
		}
	}

	escalated := variant("EscalatedEvaluation")
	properties := asMap(t, escalated["properties"], "EscalatedEvaluation.properties")
	if got := asMap(t, properties["action_taken"], "action_taken")["const"]; got != "escalated" {
		t.Errorf("EscalatedEvaluation.action_taken const=%v, want escalated", got)
	}
	required := map[any]bool{}
	list, _ := escalated["required"].([]any)
	for _, name := range list {
		required[name] = true
	}
	for _, field := range []string{"envelope_id", "escalation_id", "poll_url"} {
		if !required[field] || asMap(t, properties[field], field)["minLength"] != 1 {
			t.Errorf("EscalatedEvaluation.%s must be required and non-empty", field)
		}
	}
}

func TestEscalationResolutionDocumentsAuditFailure(t *testing.T) {
	doc := loadContract(t)
	paths := asMap(t, doc["paths"], "paths")
	for _, path := range []string{"/escalations/{id}/approve", "/escalations/{id}/deny"} {
		item := asMap(t, paths[path], "paths."+path)
		post := asMap(t, item["post"], path+" post")
		responses := asMap(t, post["responses"], path+" responses")
		unavailable := asMap(t, responses["503"], path+" responses.503")
		if unavailable["$ref"] != "#/components/responses/AuditUnavailable" {
			t.Errorf("%s 503 response = %v, want AuditUnavailable ref", path, unavailable)
		}
	}
}

func TestEscalationResolutionDocumentsConflictVariants(t *testing.T) {
	doc := loadContract(t)
	paths := asMap(t, doc["paths"], "paths")
	for _, path := range []string{"/escalations/{id}/approve", "/escalations/{id}/deny"} {
		item := asMap(t, paths[path], "paths."+path)
		post := asMap(t, item["post"], path+" post")
		responses := asMap(t, post["responses"], path+" responses")
		conflict := asMap(t, responses["409"], path+" responses.409")
		if conflict["$ref"] != "#/components/responses/ResolutionConflict" {
			t.Errorf("%s 409 response = %v, want ResolutionConflict ref", path, conflict)
		}
	}

	components := asMap(t, doc["components"], "components")
	responses := asMap(t, components["responses"], "components.responses")
	conflict := asMap(t, responses["ResolutionConflict"], "components.responses.ResolutionConflict")
	content := asMap(t, conflict["content"], "ResolutionConflict.content")
	jsonContent := asMap(t, content["application/json"], "ResolutionConflict.content.application/json")
	schema := asMap(t, jsonContent["schema"], "ResolutionConflict schema")
	oneOf, ok := schema["oneOf"].([]any)
	if !ok || len(oneOf) != 2 {
		t.Fatalf("ResolutionConflict.oneOf = %T/%v, want two variants", schema["oneOf"], schema["oneOf"])
	}
	wantRefs := []string{
		"#/components/schemas/AlreadyResolved",
		"#/components/schemas/EscalationPastDue",
	}
	for i, want := range wantRefs {
		variant := asMap(t, oneOf[i], "ResolutionConflict.oneOf")
		if variant["$ref"] != want {
			t.Errorf("ResolutionConflict.oneOf[%d] = %v, want %s", i, variant["$ref"], want)
		}
	}

	schemas := asMap(t, components["schemas"], "components.schemas")
	variants := []struct {
		name     string
		error    string
		required []string
	}{
		{name: "AlreadyResolved", error: "already resolved", required: []string{"error", "escalation"}},
		{name: "EscalationPastDue", error: "escalation_past_due", required: []string{"error", "message", "resolution_hint", "escalation"}},
	}
	for _, variant := range variants {
		contract := asMap(t, schemas[variant.name], "components.schemas."+variant.name)
		required, ok := contract["required"].([]any)
		if !ok {
			t.Fatalf("%s.required = %T, want array", variant.name, contract["required"])
		}
		gotRequired := make([]string, 0, len(required))
		for _, field := range required {
			gotRequired = append(gotRequired, field.(string))
		}
		if strings.Join(gotRequired, ",") != strings.Join(variant.required, ",") {
			t.Errorf("%s.required = %v, want %v", variant.name, gotRequired, variant.required)
		}
		properties := asMap(t, contract["properties"], "components.schemas."+variant.name+".properties")
		errorProperty := asMap(t, properties["error"], "components.schemas."+variant.name+".properties.error")
		if errorProperty["const"] != variant.error {
			t.Errorf("%s error const = %v, want %q", variant.name, errorProperty["const"], variant.error)
		}
	}
}

func TestEscalationSchemaIncludesIndeterminateAuditState(t *testing.T) {
	doc := loadContract(t)
	components := asMap(t, doc["components"], "components")
	schemas := asMap(t, components["schemas"], "components.schemas")
	escalation := asMap(t, schemas["Escalation"], "components.schemas.Escalation")
	properties := asMap(t, escalation["properties"], "components.schemas.Escalation.properties")
	state := asMap(t, properties["state"], "components.schemas.Escalation.properties.state")
	values, ok := state["enum"].([]any)
	if !ok {
		t.Fatalf("Escalation.state enum = %T, want array", state["enum"])
	}
	got := make([]string, 0, len(values))
	for _, value := range values {
		state, ok := value.(string)
		if !ok {
			t.Fatalf("Escalation.state enum value has type %T, want string", value)
		}
		got = append(got, state)
	}
	sort.Strings(got)
	want := []string{"approved", "denied", "expired", "indeterminate", "pending"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("Escalation.state enum = %v, want exactly %v", got, want)
	}
}

func TestDecisionReceiptSchemaMatchesWireContract(t *testing.T) {
	doc := loadContract(t)
	components := asMap(t, doc["components"], "components")
	schemas := asMap(t, components["schemas"], "components.schemas")
	receipt := asMap(t, schemas["DecisionReceipt"], "components.schemas.DecisionReceipt")
	if receipt["additionalProperties"] != false {
		t.Fatal("DecisionReceipt must set additionalProperties:false")
	}

	requiredRaw, ok := receipt["required"].([]any)
	if !ok {
		t.Fatal("DecisionReceipt.required must be an array")
	}
	required := map[string]bool{}
	for _, value := range requiredRaw {
		name, _ := value.(string)
		required[name] = true
	}
	wantRequired := []string{
		"receipt_version", "trace_id", "trace_hash", "hash_algorithm",
		"canonical_trace_version", "integrity_model", "decision",
		"action_taken", "timestamp", "receipt_uri",
	}
	for _, name := range wantRequired {
		if !required[name] {
			t.Errorf("DecisionReceipt.required missing %q", name)
		}
	}
	if required["issuer"] {
		t.Error("issuer must remain optional")
	}

	properties := asMap(t, receipt["properties"], "DecisionReceipt.properties")
	for _, name := range append(wantRequired, "issuer") {
		if _, exists := properties[name]; !exists {
			t.Errorf("DecisionReceipt.properties missing %q", name)
		}
	}
	pins := map[string]string{
		"receipt_version":         audit.ReceiptVersion,
		"hash_algorithm":          audit.HashAlgorithmSHA256,
		"canonical_trace_version": audit.CanonicalTraceVersion,
		"integrity_model":         audit.IntegrityModelHashChain,
	}
	for field, want := range pins {
		schema := asMap(t, properties[field], "DecisionReceipt.properties."+field)
		if schema["const"] != want {
			t.Errorf("DecisionReceipt.%s const=%v, want %q", field, schema["const"], want)
		}
	}
	if ref := asMap(t, properties["decision"], "DecisionReceipt.decision")["$ref"]; ref != "#/components/schemas/Decision" {
		t.Errorf("DecisionReceipt.decision ref=%v", ref)
	}
	if ref := asMap(t, properties["action_taken"], "DecisionReceipt.action_taken")["$ref"]; ref != "#/components/schemas/ActionTaken" {
		t.Errorf("DecisionReceipt.action_taken ref=%v", ref)
	}
}

func TestProxyResponseSchemasExposeOptionalReceipts(t *testing.T) {
	doc := loadContract(t)
	components := asMap(t, doc["components"], "components")
	schemas := asMap(t, components["schemas"], "components.schemas")

	fields := asMap(t, schemas["EvaluationResultFields"], "EvaluationResultFields")
	fieldProperties := asMap(t, fields["properties"], "EvaluationResultFields.properties")
	decisionReceipt := asMap(t, fieldProperties["decision_receipt"], "EvaluationResultFields.decision_receipt")
	if decisionReceipt["$ref"] != "#/components/schemas/DecisionReceipt" {
		t.Errorf("decision_receipt ref=%v", decisionReceipt["$ref"])
	}
	for _, required := range fields["required"].([]any) {
		if required == "decision_receipt" {
			t.Error("decision_receipt must be optional when append/receipt creation fails")
		}
	}

	escalation := asMap(t, schemas["Escalation"], "Escalation")
	escalationProperties := asMap(t, escalation["properties"], "Escalation.properties")
	resolutionReceipt := asMap(t, escalationProperties["resolution_receipt"], "Escalation.resolution_receipt")
	if resolutionReceipt["$ref"] != "#/components/schemas/DecisionReceipt" {
		t.Errorf("resolution_receipt ref=%v", resolutionReceipt["$ref"])
	}
	for _, required := range escalation["required"].([]any) {
		if required == "resolution_receipt" {
			t.Error("resolution_receipt must be optional until resolution append succeeds")
		}
	}
}

func walkRefs(t *testing.T, value any, components map[string]any) {
	t.Helper()
	switch node := value.(type) {
	case map[string]any:
		for key, child := range node {
			if key == "$ref" {
				ref, ok := child.(string)
				if !ok || !strings.HasPrefix(ref, "#/components/") {
					t.Errorf("unsupported reference %v", child)
					continue
				}
				parts := strings.Split(strings.TrimPrefix(ref, "#/components/"), "/")
				if len(parts) != 2 {
					t.Errorf("invalid component reference %q", ref)
					continue
				}
				group := asMap(t, components[parts[0]], "components."+parts[0])
				if _, exists := group[parts[1]]; !exists {
					t.Errorf("unresolved reference %q", ref)
				}
			}
			walkRefs(t, child, components)
		}
	case []any:
		for _, child := range node {
			walkRefs(t, child, components)
		}
	}
}

func TestOpenAPICoversProxyMux(t *testing.T) {
	doc := loadContract(t)
	paths := asMap(t, doc["paths"], "paths")
	got := make([]string, 0, len(paths))
	for path, value := range paths {
		item := asMap(t, value, "paths."+path)
		for _, method := range []string{"get", "post", "put", "patch", "delete"} {
			if _, ok := item[method]; ok {
				got = append(got, strings.ToUpper(method)+" "+path)
			}
		}
	}
	sort.Strings(got)
	want := []string{
		"GET /escalations", "GET /escalations/{id}", "GET /healthz", "GET /metrics", "GET /policies", "GET /readyz",
		"POST /escalations/{id}/approve", "POST /escalations/{id}/deny", "POST /evaluate", "POST /reload",
	}
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("documented operations differ\ngot:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	source, err := os.ReadFile("../cmd/tg-proxy/main.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`mux\.HandleFunc\("([^"]+)"`)
	matches := re.FindAllStringSubmatch(string(source), -1)
	registered := map[string]bool{}
	for _, match := range matches {
		registered[match[1]] = true
	}
	for _, path := range pathsFromContract(paths) {
		muxPath := path
		if strings.HasPrefix(path, "/escalations/{id}") {
			muxPath = "/escalations/"
		}
		if !registered[muxPath] {
			t.Errorf("documented path %s has no proxy mux registration", path)
		}
	}
	for path := range registered {
		covered := paths[path] != nil || path == "/escalations/"
		if !covered {
			t.Errorf("proxy mux path %s is undocumented", path)
		}
	}
}

func pathsFromContract(paths map[string]any) []string {
	result := make([]string, 0, len(paths))
	for path := range paths {
		result = append(result, path)
	}
	return result
}

func TestActionEnvelopeIncludesCwdAndIntegrity(t *testing.T) {
	doc := loadContract(t)
	components := asMap(t, doc["components"], "components")
	schemas := asMap(t, components["schemas"], "components.schemas")
	env := asMap(t, schemas["ActionEnvelope"], "components.schemas.ActionEnvelope")
	props := asMap(t, env["properties"], "ActionEnvelope.properties")

	cwd := asMap(t, props["cwd"], "ActionEnvelope.properties.cwd")
	if cwd["type"] != "string" {
		t.Errorf("ActionEnvelope.cwd type=%v, want string", cwd["type"])
	}
	integrity := asMap(t, props["integrity"], "ActionEnvelope.properties.integrity")
	intProps := asMap(t, integrity["properties"], "ActionEnvelope.integrity.properties")
	for _, field := range []string{"hash", "signed_by"} {
		f := asMap(t, intProps[field], "ActionEnvelope.integrity."+field)
		if f["type"] != "string" {
			t.Errorf("ActionEnvelope.integrity.%s type=%v, want string", field, f["type"])
		}
	}
}

func TestActionEnvelopeIDRejectsPathSeparators(t *testing.T) {
	doc := loadContract(t)
	components := asMap(t, doc["components"], "components")
	schemas := asMap(t, components["schemas"], "components.schemas")
	env := asMap(t, schemas["ActionEnvelope"], "components.schemas.ActionEnvelope")
	props := asMap(t, env["properties"], "ActionEnvelope.properties")
	id := asMap(t, props["envelope_id"], "ActionEnvelope.properties.envelope_id")
	excluded := asMap(t, id["not"], "envelope_id.not")
	dots, ok := excluded["enum"].([]any)
	if !ok || len(dots) != 2 || dots[0] != "." || dots[1] != ".." {
		t.Fatalf("unexpected excluded dot segments: %v", dots)
	}
	pattern, ok := id["pattern"].(string)
	if !ok {
		t.Fatalf("ActionEnvelope.envelope_id pattern = %T, want string", id["pattern"])
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		t.Fatalf("ActionEnvelope.envelope_id pattern %q: %v", pattern, err)
	}
	for value, want := range map[string]bool{
		"": true, "env-1": true, "urn:env.1_a b": true,
		"/": false, `\`: false, "a/b": false, `a\b`: false, "../env": false, "env\n/b": false,
	} {
		if got := re.MatchString(value); got != want {
			t.Errorf("envelope_id %q matches = %v, want %v", value, got, want)
		}
	}
}

func TestReadyz503DocumentsAuditPoisoned(t *testing.T) {
	doc := loadContract(t)
	paths := asMap(t, doc["paths"], "paths")
	readyz := asMap(t, paths["/readyz"], "paths./readyz")
	get := asMap(t, readyz["get"], "/readyz.get")
	responses := asMap(t, get["responses"], "/readyz.responses")
	r503 := asMap(t, responses["503"], "/readyz.responses.503")
	desc, _ := r503["description"].(string)
	if !strings.Contains(desc, "auditPoisoned") {
		t.Errorf("/readyz 503 description %q does not document auditPoisoned", desc)
	}
}
