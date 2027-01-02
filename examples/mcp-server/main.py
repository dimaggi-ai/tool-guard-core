#!/usr/bin/env python3
"""Minimal MCP stdio bridge that evaluates every tool call through tg-proxy."""

import argparse
import json
import logging
import sys
import time
import urllib.error
import urllib.request


NO_ID = object()
TOOL_GROUPS = {
    "issue_refund": "monetary_outflow",
    "export_customer_data": "data_export",
}


def read_line_delimited(reader):
    line = reader.readline()
    if not line:
        raise EOFError
    return line.rstrip(b"\r\n")


def read_length_prefixed(reader):
    content_length = None
    while True:
        line = reader.readline()
        if not line:
            raise EOFError
        line = line.rstrip(b"\r\n").decode("latin1")
        if not line:
            break
        if line.lower().startswith("content-length:"):
            try:
                content_length = int(line[len("Content-Length:") :].strip())
            except ValueError as exc:
                raise ValueError("bad Content-Length: %s" % exc) from exc
    if content_length is None or content_length < 0:
        raise ValueError("missing Content-Length header")
    if content_length > 1 << 22:
        raise ValueError("content-length %d exceeds 4 MiB cap" % content_length)
    chunks = []
    remaining = content_length
    while remaining:
        chunk = reader.read(remaining)
        if not chunk:
            raise EOFError("unexpected EOF")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def json_error(raw, exc):
    if not raw.strip() or (isinstance(exc, json.JSONDecodeError) and exc.pos >= len(raw)):
        return "unexpected end of JSON input"
    return str(exc)


def proxy_post(url, value):
    request = urllib.request.Request(
        url,
        data=json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.read(1 << 20)
    except urllib.error.HTTPError as exc:
        return exc.read(1 << 20)


class Server:
    def __init__(self, tg_proxy, agent_id, org_id, framing="line-delimited", out=None):
        self.tg_proxy = tg_proxy
        self.agent_id = agent_id
        self.org_id = org_id
        self.framing = framing
        self.out = out

    def handle(self, request):
        if "id" not in request:
            logging.info("notification: %s", request.get("method", ""))
            return
        method = request.get("method", "")
        request_id = request["id"]
        if method == "initialize":
            self.write(
                request_id,
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "tool-guard-mcp-bridge", "version": "0.1.0"},
                },
            )
        elif method == "tools/list":
            self.write(request_id, {"tools": self.tool_descriptions()})
        elif method == "tools/call":
            self.handle_tool_call(request)
        else:
            self.write_error(request_id, -32601, "method not found: " + method)

    @staticmethod
    def tool_descriptions():
        return [
            {
                "name": "issue_refund",
                "description": "Issue a customer refund. GATED BY TOOL GUARD \u2014 over-cap requests will be denied.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "amount": {"type": "number"},
                        "reason": {"type": "string"},
                    },
                    "required": ["amount", "reason"],
                },
            },
            {
                "name": "export_customer_data",
                "description": "Export customer records. GATED BY TOOL GUARD \u2014 over-cap / PII without legal-hold / erased-customer requests will be denied.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "row_count": {"type": "number"},
                        "customer_id_count": {"type": "number"},
                        "fields": {"type": "string"},
                        "legal_hold_ticket": {"type": "string"},
                        "customer_status": {"type": "string"},
                    },
                },
            },
        ]

    def handle_tool_call(self, request):
        request_id = request["id"]
        if "params" not in request:
            self.write_error(request_id, -32602, "invalid params: unexpected end of JSON input")
            return
        params = request["params"]
        if params is None:
            params = {}
        if not isinstance(params, dict):
            self.write_error(request_id, -32602, "invalid params: params must be an object")
            return
        name = params.get("name", "")
        if not isinstance(name, str):
            self.write_error(request_id, -32602, "invalid params: name must be a string")
            return
        arguments = params.get("arguments")
        envelope = {
            "envelope_id": "mcp-%d" % time.time_ns(),
            "agent_id": self.agent_id,
            "session_id": "mcp-stdio",
            "org_id": self.org_id,
            "tool_name": name,
            "tool_group": TOOL_GROUPS.get(name, ""),
            "parameters": arguments,
        }
        try:
            body = proxy_post(self.tg_proxy + "/evaluate", envelope)
        except Exception as exc:
            self.tool_call_result(request_id, "tool guard unreachable: " + str(exc), True)
            return
        try:
            result = json.loads(body)
            if not isinstance(result, dict):
                raise ValueError("response must be an object")
        except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.tool_call_result(request_id, "tool guard returned invalid JSON: " + str(exc), True)
            return
        decision = result.get("decision", "")
        action = result.get("action_taken", "")
        reason = result.get("decision_reason", "")
        logging.info("tool=%s decision=%s action_taken=%s reason=%r", name, decision, action, reason)
        if action in ("allowed", "allowed_shadow"):
            text = "[STUB] %s executed successfully" % name
            is_error = False
        elif action == "denied":
            text = "DENIED BY POLICY: " + reason
            is_error = True
        elif action == "escalated":
            text = "ESCALATED FOR HUMAN APPROVAL: " + reason
            is_error = True
        elif action == "flagged":
            text = "[STUB] %s executed (flagged for review): %s" % (name, reason)
            is_error = False
        else:
            text = "unknown action_taken: " + action
            is_error = True
        self.tool_call_result(request_id, text, is_error)

    def tool_call_result(self, request_id, text, is_error):
        self.write(
            request_id,
            {"content": [{"type": "text", "text": text}], "isError": is_error},
        )

    def write(self, request_id, result):
        if request_id is NO_ID:
            return
        self.emit({"jsonrpc": "2.0", "id": request_id, "result": result})

    def write_error(self, request_id, code, message):
        self.emit(
            {
                "jsonrpc": "2.0",
                "id": None if request_id is NO_ID else request_id,
                "error": {"code": code, "message": message},
            }
        )

    def emit(self, response):
        body = json.dumps(response, separators=(",", ":"), ensure_ascii=False).encode()
        out = self.out if self.out is not None else sys.stdout.buffer
        if self.framing == "length-prefixed":
            out.write(("Content-Length: %d\r\n\r\n" % len(body)).encode())
            out.write(body)
        else:
            out.write(body + b"\n")
        out.flush()


def serve(args):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    logging.info("mcp-server starting; tg-proxy=%s framing=%s", args.tg_proxy, args.framing)
    reader = sys.stdin.buffer
    framing = args.framing
    if framing == "auto":
        first = reader.peek(1)
        if not first:
            return
        framing = "length-prefixed" if first.startswith(b"C") else "line-delimited"
    logging.info("mcp-server using framing=%s", framing)
    server = Server(args.tg_proxy, args.agent_id, args.org_id, framing)
    while True:
        try:
            raw = read_length_prefixed(reader) if framing == "length-prefixed" else read_line_delimited(reader)
        except EOFError:
            return
        except Exception as exc:
            logging.error("stdin: %s", exc)
            return
        if not raw.strip():
            continue
        try:
            request = json.loads(raw)
            if not isinstance(request, dict):
                raise ValueError("request must be an object")
        except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            server.write_error(NO_ID, -32700, "parse error: " + json_error(raw, exc))
            continue
        server.handle(request)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-tg-proxy", "--tg-proxy", default="http://127.0.0.1:9090")
    parser.add_argument("-agent-id", "--agent-id", default="mcp-bridge")
    parser.add_argument("-org-id", "--org-id", default="demo")
    parser.add_argument("-framing", "--framing", default="auto")
    serve(parser.parse_args())


if __name__ == "__main__":
    main()
