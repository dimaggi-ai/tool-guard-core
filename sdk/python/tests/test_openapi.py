"""Check the published contract and exercise each operation against a live proxy."""
from pathlib import Path
import re

import httpx
from jsonschema import Draft202012Validator
import pytest
import yaml

from .test_contract import tg_proxy_shadow, tg_proxy_binary, binaries

ROOT = Path(__file__).resolve().parents[3]
DOC = yaml.safe_load((ROOT / "api/openapi.yaml").read_bytes())
SCHEMAS = DOC["components"]["schemas"]
ROUTES = {
    "/healthz": ("get", 200),
    "/readyz": ("get", 200),
    "/metrics": ("get", 200),
    "/policies": ("get", 200),
    "/evaluate": ("post", 200),
    "/reload": ("post", 200),
    "/escalations": ("get", 200),
    "/escalations/{id}": ("get", 404),
    "/escalations/{id}/approve": ("post", 401),
    "/escalations/{id}/deny": ("post", 401),
}


def resolve(item):
    if "$ref" not in item:
        return item
    prefix, group, name = item["$ref"].split("/")[1:]
    assert prefix == "components" and item["$ref"].startswith("#/")
    return DOC["components"][group][name]


def walk(value):
    if isinstance(value, dict):
        resolve(value)
        for child in value.values():
            walk(child)
    if isinstance(value, list):
        for child in value:
            walk(child)


def test_contract():
    assert DOC["openapi"] == "3.1.0"
    walk(DOC)
    operations = {(p, method): op for p, item in DOC["paths"].items()
                  for method, op in item.items() if method != "parameters"}
    assert set(operations) == {(p, method) for p, (method, _) in ROUTES.items()}
    ids = [op["operationId"] for op in operations.values()]
    assert all(ids) and len(set(ids)) == len(ids)
    proxy = (ROOT / "crates/tg-proxy/src/main.rs").read_text()
    routes = set(re.findall(r'"(/[-a-z]+)"\s*(?:=>|\|)', proxy))
    assert routes == {p for p in ROUTES if "{" not in p}
    for name in ("EvaluationResult", "EscalatedEvaluation"):
        schema = SCHEMAS[name]
        assert schema["unevaluatedProperties"] is False
        assert resolve(schema["allOf"][0]) is SCHEMAS["EvaluationResultFields"]
    fields = SCHEMAS["EvaluationResultFields"]
    assert "additionalProperties" not in fields
    rules = fields["properties"]["applied_rule_results"]
    assert rules["type"] == "array" and resolve(rules["items"]) is SCHEMAS["RuleResult"]
    citation, = fields["properties"]["applied_primary_citation"]["allOf"]
    assert resolve(citation) is SCHEMAS["Citation"]
    escalation = SCHEMAS["Escalation"]
    assert sorted(escalation["properties"]["state"]["enum"]) == [
        "approved", "denied", "expired", "indeterminate", "pending"]
    for name, obj in [("decision_receipt", fields), ("resolution_receipt", escalation)]:
        assert resolve(obj["properties"][name]) is SCHEMAS["DecisionReceipt"]
        assert name not in obj["required"]
    receipt = SCHEMAS["DecisionReceipt"]
    assert receipt["additionalProperties"] is False
    required = {"receipt_version", "trace_id", "trace_hash", "hash_algorithm",
                "canonical_trace_version", "integrity_model", "decision", "action_taken",
                "timestamp", "receipt_uri"}
    assert set(receipt["required"]) == required
    props = receipt["properties"]
    assert set(props) >= required | {"issuer"}
    assert resolve(props["decision"]) is SCHEMAS["Decision"]
    assert resolve(props["action_taken"]) is SCHEMAS["ActionTaken"]
    for key, value in dict(receipt_version="1", hash_algorithm="sha256",
                           canonical_trace_version="v2", integrity_model="hash-chain").items():
        assert props[key]["const"] == value
    responses = DOC["components"]["responses"]
    for action in ("approve", "deny"):
        codes = DOC["paths"]["/escalations/{id}/" + action]["post"]["responses"]
        assert resolve(codes["503"]) is responses["AuditUnavailable"]
        assert resolve(codes["409"]) is responses["ResolutionConflict"]
    conflict = responses["ResolutionConflict"]["content"]["application/json"]["schema"]
    variants = [resolve(ref) for ref in conflict["oneOf"]]
    assert variants == [SCHEMAS["AlreadyResolved"], SCHEMAS["EscalationPastDue"]]
    assert variants[0]["required"] == ["error", "escalation"]
    assert variants[1]["required"] == ["error", "message", "resolution_hint", "escalation"]
    assert [v["properties"]["error"]["const"] for v in variants] == [
        "already resolved", "escalation_past_due"]


@pytest.mark.parametrize("path", ROUTES)
def test_live_response(tg_proxy_shadow, path):
    method, status = ROUTES[path]
    data = {"tool_name": "issue_refund", "tool_group": "monetary_outflow",
            "parameters": {"amount": 900}, "amount": 900}
    response = httpx.request(method, tg_proxy_shadow + path.replace("{id}", "missing"),
                             json=data if path == "/evaluate" else None, trust_env=False)
    assert response.status_code == status, response.text
    spec = resolve(DOC["paths"][path][method]["responses"][str(status)])
    media = response.headers["Content-Type"].split(";")[0]
    schema = spec["content"][media]["schema"]
    body = response.json() if media == "application/json" else response.text
    Draft202012Validator({"components": DOC["components"], **schema}).validate(body)
