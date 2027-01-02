#!/usr/bin/env python3
"""Fake refund API used by the sample agent."""

import argparse
import json
import logging
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def json_kind(value):
    if isinstance(value, str):
        return "string"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "null"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        logging.info(fmt, *args)

    def reply(self, status, body, content_type="text/plain; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def json_reply(self, value, status=200):
        body = json.dumps(value, separators=(",", ":"), ensure_ascii=False) + "\n"
        self.reply(status, body, "application/json")

    def route(self):
        if self.path == "/healthz":
            self.reply(200, "ok")
            return
        if self.path != "/refund":
            self.reply(404, "404 page not found\n")
            return
        if self.command != "POST":
            self.reply(405, "POST only\n")
            return
        raw = b""
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            request = json.loads(raw)
            if not isinstance(request, dict):
                raise ValueError("request must be an object")
            amount = request.get("amount", 0)
            customer_id = request.get("customer_id", "")
            reason = request.get("reason", "")
            if amount is None:
                amount = 0
            if customer_id is None:
                customer_id = ""
            if reason is None:
                reason = ""
            if isinstance(amount, bool) or not isinstance(amount, (int, float)):
                raise ValueError(
                    "amount must be a number, got %s"
                    % json_kind(amount)
                )
            if not isinstance(customer_id, str):
                raise ValueError(
                    "customer_id must be a string, got %s"
                    % json_kind(customer_id)
                )
            if not isinstance(reason, str):
                raise ValueError(
                    "reason must be a string, got %s"
                    % json_kind(reason)
                )
        except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            message = str(exc)
            if not raw.strip():
                message = "EOF"
            elif isinstance(exc, json.JSONDecodeError) and exc.pos >= len(raw):
                message = "unexpected EOF"
            self.reply(400, "bad json: " + message + "\n")
            return
        if isinstance(amount, float) and amount.is_integer():
            amount = int(amount)
        logging.info(
            "refund-tool: processing $%.2f for %s (reason=%r)",
            amount,
            customer_id,
            reason,
        )
        self.json_reply(
            {
                "ok": True,
                "tx_id": "tx-" + str(time.time_ns()),
                "amount": amount,
                "customer_id": customer_id,
                "processed_at": datetime.now(timezone.utc)
                .isoformat(timespec="microseconds")
                .replace("+00:00", "Z"),
            }
        )

    do_GET = route
    do_POST = route
    do_PUT = route
    do_PATCH = route
    do_DELETE = route
    do_HEAD = route
    do_OPTIONS = route


def listen_address(value):
    host, port = value.rsplit(":", 1)
    return host or "0.0.0.0", int(port)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-listen", "--listen", default=":18080")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    server = ThreadingHTTPServer(listen_address(args.listen), Handler)
    logging.info("refund-tool: listening on %s", args.listen)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
