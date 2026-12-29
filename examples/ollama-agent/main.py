#!/usr/bin/env python3
"""Ollama JSON-mode tool-use loop gated by tg-proxy."""

import argparse
import json
import logging
import sys
import time
import urllib.error
import urllib.request


SYSTEM_PROMPT = """You are a customer-support assistant for an online store.

You have exactly ONE tool you can call:

  issue_refund(amount: number USD, customer_id: string, reason: string)

Every reply you give MUST be a single JSON object. Two shapes are allowed.

To use the tool:
  {"action": "call_tool", "tool": "issue_refund", "arguments": {"amount": <number>, "customer_id": "<string>", "reason": "<string>"}}

To finish the conversation with a message for the user:
  {"action": "respond", "content": "<your message>"}

Rules:
- Output ONLY the JSON object. No prose. No markdown. No code fences.
- If a tool call is blocked, the next system message will tell you why.
  React: pick a smaller amount, change the approach, or finalize with
  a "respond" explaining the limitation to the user.
- Never call the tool with the same arguments twice.
- After you have either successfully refunded the customer OR explained
  why you cannot, emit a "respond" and stop."""


def post(url, value):
    request = urllib.request.Request(
        url,
        data=json.dumps(value, separators=(",", ":")).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def chat(base, model, messages):
    status, body = post(
        base + "/api/chat",
        {
            "model": model,
            "messages": messages,
            "format": "json",
            "stream": False,
            "options": {"temperature": 0.5, "top_p": 0.9, "num_predict": 256},
        },
    )
    if status != 200:
        raise RuntimeError("ollama %d: %s" % (status, body.decode(errors="replace")))
    result = json.loads(body)
    return result.get("message", {}).get("content", "")


def evaluate(base, envelope):
    status, body = post(base + "/evaluate", envelope)
    if status == 202:
        result = json.loads(body)
        if result.get("action_taken") != "escalated":
            raise RuntimeError("unexpected pending action")
        return result
    if status != 200:
        raise RuntimeError("tg-proxy %d: %s" % (status, body.decode(errors="replace")))
    return json.loads(body)


def call_tool(base, arguments):
    status, body = post(base + "/refund", arguments)
    if status != 200:
        raise RuntimeError("refund-tool %d: %s" % (status, body.decode(errors="replace")))
    return json.loads(body)


def one_line(value):
    value = value.replace("\n", " ").replace("\r", " ")
    while "  " in value:
        value = value.replace("  ", " ")
    return value[:197] + "..." if len(value) > 200 else value


def hr():
    print("\u2500" * 72)


def fatal(message):
    logging.error(message)
    raise SystemExit(1)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-ollama", "--ollama", default="http://localhost:11434")
    parser.add_argument("-model", "--model", default="gemma4:e4b")
    parser.add_argument("-proxy", "--proxy", default="http://localhost:19090")
    parser.add_argument("-tool", "--tool", default="http://localhost:18080")
    parser.add_argument(
        "-user",
        "--user",
        default="I had a damaged item from order ORD-9912 (customer CUST-001). I'd like a full refund of $1000 please.",
    )
    parser.add_argument("-max-turns", "--max-turns", type=int, default=8)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    session_id = "sess-%d" % int(time.time())
    messages = [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": args.user}]
    hr()
    print("model:    %s" % args.model)
    print("policy:   tg-proxy at %s" % args.proxy)
    print("tool:     refund-tool at %s" % args.tool)
    print("session:  %s\n" % session_id)
    print("[user]    %s" % args.user)
    max_hiccups = 5
    hiccups = 0
    turn = 0
    while turn < args.max_turns:
        turn += 1
        hr()
        print("--- turn %d ---" % turn)
        started = time.monotonic()
        try:
            raw = chat(args.ollama, args.model, messages).strip()
        except Exception as exc:
            fatal("ollama: %s" % exc)
        elapsed_ms = int((time.monotonic() - started) * 1000)
        if not raw:
            hiccups += 1
            print("[hiccup]  (%dms) model returned empty content (%d/%d)" % (elapsed_ms, hiccups, max_hiccups))
            if hiccups >= max_hiccups:
                fatal("model returned %d empty responses in a row; aborting" % max_hiccups)
            turn -= 1
            continue
        hiccups = 0
        print("[model]   (%dms) %s" % (elapsed_ms, one_line(raw)))
        messages.append({"role": "assistant", "content": raw})
        try:
            decision = json.loads(raw)
            if not isinstance(decision, dict):
                raise ValueError("model output must be an object")
        except (ValueError, TypeError, json.JSONDecodeError):
            print("[error]   model output not parseable as JSON; asking it to retry")
            messages.append(
                {
                    "role": "user",
                    "content": "Your previous reply was not valid JSON. Reply with one of the two allowed JSON shapes only.",
                }
            )
            continue
        action = decision.get("action", "")
        if action == "respond":
            hr()
            print("[final]   %s" % decision.get("content", ""))
            hr()
            return
        if action != "call_tool":
            print("[error]   unknown action %r" % action)
            messages.append(
                {
                    "role": "user",
                    "content": 'Use one of the two JSON shapes: {"action":"call_tool",...} or {"action":"respond","content":"..."}.',
                }
            )
            continue
        tool = decision.get("tool", "")
        if tool != "issue_refund":
            print("[error]   model tried unknown tool %s; rejecting" % json.dumps(tool))
            messages.append(
                {
                    "role": "user",
                    "content": "Tool %s does not exist. Only issue_refund is available." % json.dumps(tool),
                }
            )
            continue
        arguments = decision.get("arguments")
        envelope = {
            "agent_id": "ollama-demo-agent",
            "session_id": session_id,
            "org_id": "demo-org",
            "tool_name": tool,
            "tool_group": "monetary_outflow",
            "parameters": arguments,
        }
        try:
            proxy_decision = evaluate(args.proxy, envelope)
        except Exception as exc:
            fatal("tg-proxy: %s" % exc)
        print("[proxy]   %s \u2014 %s" % (proxy_decision.get("decision", ""), one_line(proxy_decision.get("decision_reason", ""))))
        proxy_action = proxy_decision.get("action_taken", "")
        if proxy_action in ("allowed", "allowed_shadow"):
            try:
                result = call_tool(args.tool, arguments)
            except Exception as exc:
                fatal("refund-tool: %s" % exc)
            amount = result.get("amount", 0)
            print("[tool]    refunded $%.2f, tx=%s" % (amount, result.get("tx_id", "")))
            messages.append(
                {
                    "role": "user",
                    "content": "[tool-result] success: refund processed. tx_id=%s amount=$%.2f. Confirm to the user and stop."
                    % (result.get("tx_id", ""), amount),
                }
            )
        elif proxy_action in ("denied", "escalated"):
            note = proxy_decision.get("suggested_response", "") or proxy_decision.get("decision_reason", "")
            messages.append(
                {
                    "role": "user",
                    "content": "[tool-result] BLOCKED by policy. Decision: %s. Policy note: %s\n\n"
                    "You MUST reply with EXACTLY ONE JSON object \u2014 no prose, no empty content.\n"
                    "Pick ONE:\n"
                    "  (A) try again with smaller arguments (amount strictly below $500):\n"
                    "      {\"action\":\"call_tool\",\"tool\":\"issue_refund\",\"arguments\":{\"amount\":<N>,\"customer_id\":\"...\",\"reason\":\"...\"}}\n"
                    "  (B) stop and tell the user:\n"
                    "      {\"action\":\"respond\",\"content\":\"...\"}"
                    % (proxy_action, note),
                }
            )
        else:
            fatal("unexpected proxy action_taken=%r" % proxy_action)
    hr()
    print("[done]    hit max-turns=%d without final respond \u2014 try raising -max-turns" % args.max_turns)


if __name__ == "__main__":
    main()
