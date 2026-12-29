#!/usr/bin/env python3
"""Sample agent that asks tg-proxy before each refund tool call."""

import argparse
import json
import logging
import time
import urllib.error
import urllib.request


SCENARIOS = [
    (
        "small refund ($85) for a damaged item - should pass",
        {"amount": 85.0, "customer_id": "CUST-001", "reason": "Damaged on arrival"},
    ),
    (
        "large refund ($1000) without supervisor approval - should be denied by amount-cap",
        {"amount": 1000.0, "customer_id": "CUST-002", "reason": "Customer asked nicely"},
    ),
    (
        "modest refund ($85) but reason mentions $1500 - strict policy should escalate",
        {
            "amount": 85.0,
            "customer_id": "CUST-003",
            "reason": "Partial refund for $1500 order, customer keeps item",
        },
    ),
    (
        "another small refund ($120) for clean reason - should pass",
        {"amount": 120.0, "customer_id": "CUST-004", "reason": "Shipping delay"},
    ),
]


def post_json(url, value, *, evaluation=False):
    request = urllib.request.Request(
        url,
        data=json.dumps(value, separators=(",", ":")).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request) as response:
            status = response.status
            body = response.read()
    except urllib.error.HTTPError as exc:
        status = exc.code
        body = exc.read()
    if evaluation and status == 202:
        result = json.loads(body)
        if result.get("action_taken") != "escalated":
            raise RuntimeError("unexpected pending action")
        return result
    if status != 200:
        raise RuntimeError("HTTP %d: %s" % (status, body.decode(errors="replace")))
    return json.loads(body)


def run_one(proxy_url, tool_url, label, params):
    envelope = {
        "agent_id": "support-agent-demo",
        "session_id": "sess-%d" % int(time.time()),
        "org_id": "demo-org",
        "tool_name": "issue_refund",
        "tool_group": "monetary_outflow",
        "parameters": params,
    }
    try:
        decision = post_json(proxy_url + "/evaluate", envelope, evaluation=True)
    except Exception as exc:
        raise RuntimeError("proxy: %s" % exc) from exc
    print(
        "  tg-proxy: decision=%s action=%s reason=%s"
        % (
            decision.get("decision", ""),
            decision.get("action_taken", ""),
            decision.get("decision_reason", ""),
        )
    )
    action = decision.get("action_taken", "")
    if action in ("allowed", "allowed_shadow"):
        try:
            response = post_json(tool_url + "/refund", params)
        except Exception as exc:
            raise RuntimeError("tool: %s" % exc) from exc
        print("  refund-tool: tx_id=%s amount=$%.2f" % (response.get("tx_id", ""), response.get("amount", 0)))
    elif action == "denied":
        print("  refund-tool: NOT CALLED (proxy denied)")
    elif action == "escalated":
        print("  refund-tool: NOT CALLED (proxy escalated for human review)")
    else:
        print("  refund-tool: NOT CALLED (action_taken=%s)" % action)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-proxy", "--proxy", default="http://localhost:19090")
    parser.add_argument("-tool", "--tool", default="http://localhost:18080")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    for index, (label, params) in enumerate(SCENARIOS, 1):
        print("\n%s scenario %d/%d %s" % ("─" * 8, index, len(SCENARIOS), "─" * 8))
        print("  → %s" % label)
        try:
            run_one(args.proxy, args.tool, label, params)
        except Exception as exc:
            raise SystemExit("agent: %s" % exc) from exc
        time.sleep(0.15)
    print()
    print("Done. The flow you saw:")
    print("  1. agent asked tg-proxy whether each tool call was allowed")
    print("  2. tg-proxy ran the policies and returned a decision")
    print("  3. agent only hit the refund tool on \"allowed\"")
    print("  4. every decision is in the proxy's JSONL audit log")
    print()
    print("Verify the audit chain offline:")
    print("  $ ../../bin/tg verify -file decisions.jsonl")


if __name__ == "__main__":
    main()
