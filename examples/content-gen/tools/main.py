#!/usr/bin/env python3
"""Mock generative-AI tools."""

import argparse
import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


TOOLS = [
    "generate_image",
    "image_to_image",
    "edit_image",
    "inpaint_image",
    "generate_audio",
    "text_to_speech",
    "clone_voice",
    "generate_music",
    "generate_song",
    "generate_text",
    "complete_chat",
    "brainstorm",
    "summarise",
]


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

    def route(self):
        if self.path == "/healthz":
            self.reply(200, "ok")
            return
        tool = self.path[1:] if self.path.startswith("/") else self.path
        if tool not in TOOLS:
            body = "content-gen mock tools\nAvailable endpoints (POST JSON):\n"
            body += "".join("  /%s\n" % name for name in TOOLS)
            self.reply(200, body, "text/plain")
            return
        if self.command != "POST":
            self.reply(405, "POST only\n")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(min(length, 1 << 20))
            if length > 1 << 20:
                self.close_connection = True
            request = json.loads(body)
            if not isinstance(request, dict):
                request = {}
        except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError):
            # The mock accepts requests even when it cannot decode the body.
            request = {}
        prompt = request.get("prompt", "")
        if not isinstance(prompt, str):
            prompt = ""
        logging.info("tool=%s prompt=%r", tool, prompt.replace("\n", " ")[:80])
        response = {
            "tool": tool,
            "stub_output": "[STUB] %s would produce output here" % tool,
            "received_prompt": prompt,
        }
        self.reply(
            200,
            json.dumps(response, separators=(",", ":"), ensure_ascii=False) + "\n",
            "application/json",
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
    parser.add_argument("-listen", "--listen", default=":18091")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    server = ThreadingHTTPServer(listen_address(args.listen), Handler)
    logging.info("content-gen-tools listening on %s (13 tool endpoints)", args.listen)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
