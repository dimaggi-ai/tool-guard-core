#!/usr/bin/env python3
"""Tests for MCP tool-call action handling."""

import io
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import main as mcp


class ProxyHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/evaluate":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        body = json.dumps(
            {
                "decision": self.server.decision,
                "action_taken": self.server.action,
                "decision_reason": "test reason",
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


class ToolCallTests(unittest.TestCase):
    def test_handle_tool_call_uses_applied_action(self):
        cases = [
            ("shadow deny proceeds", "denied", "allowed_shadow", False, "executed successfully"),
            ("flag proceeds", "flagged", "flagged", False, "flagged for review"),
            ("deny blocks", "denied", "denied", True, "DENIED BY POLICY"),
            ("unknown fails closed", "allowed", "future_action", True, "unknown action_taken"),
        ]
        for name, decision, action, want_error, want_text in cases:
            with self.subTest(name=name):
                proxy = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
                proxy.decision = decision
                proxy.action = action
                thread = threading.Thread(target=proxy.serve_forever, daemon=True)
                thread.start()
                try:
                    out = io.BytesIO()
                    server = mcp.Server(
                        "http://127.0.0.1:%d" % proxy.server_port,
                        "test-agent",
                        "test-org",
                        out=out,
                    )
                    server.handle_tool_call(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {
                                "name": "issue_refund",
                                "arguments": {"amount": 750, "reason": "test"},
                            },
                        }
                    )
                    response = json.loads(out.getvalue())
                    result = response["result"]
                    self.assertEqual(result["isError"], want_error)
                    self.assertEqual(len(result["content"]), 1)
                    self.assertIn(want_text, result["content"][0]["text"])
                finally:
                    proxy.shutdown()
                    proxy.server_close()
                    thread.join()


if __name__ == "__main__":
    unittest.main()
