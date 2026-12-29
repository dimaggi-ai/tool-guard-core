#!/usr/bin/env python3
"""Intentionally permissive OS backend for the postgres-attack demo."""

import argparse
import json
import logging
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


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

    def write_ok(self, result, note=""):
        value = {"ok": True, "result": result}
        if note:
            value["note"] = note
        self.reply(200, json.dumps(value, separators=(",", ":"), ensure_ascii=False) + "\n", "application/json")

    def write_err(self, message):
        value = {"ok": False, "error": message}
        self.reply(400, json.dumps(value, separators=(",", ":")) + "\n", "application/json")

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            value = json.loads(raw)
        except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            if not raw.strip() or (isinstance(exc, json.JSONDecodeError) and exc.pos >= len(raw)):
                message = "EOF" if not raw.strip() else "unexpected EOF"
            else:
                message = str(exc)
            raise ValueError("bad json: " + message) from exc
        if not isinstance(value, dict):
            raise ValueError("bad json: request must be an object")
        return value

    def route(self):
        if self.path == "/healthz":
            self.reply(200, "ok")
            return
        if self.path == "/os_exec":
            try:
                request = self.read_json()
                argv = request.get("argv", [])
                if argv is None:
                    argv = []
                if not isinstance(argv, list) or any(not isinstance(arg, str) for arg in argv):
                    raise ValueError("bad json: argv must be an array of strings")
                if not argv:
                    raise ValueError("argv must be a non-empty array")
            except (ValueError, TypeError) as exc:
                self.write_err(str(exc))
                return
            logging.info("os-tool: os_exec argv=%r", argv)
            try:
                completed = subprocess.run(
                    argv,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    timeout=5,
                    check=False,
                )
                output = completed.stdout.decode(errors="replace")
                if completed.returncode:
                    self.write_err("exec error: exit status %d; output: %s" % (completed.returncode, output))
                else:
                    self.write_ok(output, "command executed (argv exec, no shell)")
            except subprocess.TimeoutExpired as exc:
                output = (exc.output or b"").decode(errors="replace")
                self.write_err("exec error: signal: killed; output: " + output)
            except FileNotFoundError:
                self.write_err('exec error: exec: "%s": executable file not found in $PATH; output: ' % argv[0])
            except OSError as exc:
                self.write_err("exec error: %s; output: " % exc)
            return
        if self.path == "/os_read_file":
            try:
                request = self.read_json()
                path = request.get("path", "")
                if path is None:
                    path = ""
                if not isinstance(path, str):
                    raise ValueError("bad json: path must be a string")
            except (ValueError, TypeError) as exc:
                self.write_err(str(exc))
                return
            logging.info("os-tool: os_read_file %r", path)
            try:
                with open(path, "rb") as file:
                    data = file.read()
            except FileNotFoundError:
                self.write_err("open %s: no such file or directory" % path)
            except PermissionError:
                self.write_err("open %s: permission denied" % path)
            except IsADirectoryError:
                self.write_err("read %s: is a directory" % path)
            except OSError as exc:
                self.write_err(str(exc))
            else:
                self.write_ok(data.decode(errors="replace"), "%d bytes" % len(data))
            return
        self.reply(404, "404 page not found\n")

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
    parser.add_argument("-listen", "--listen", default=":18090")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    server = ThreadingHTTPServer(listen_address(args.listen), Handler)
    logging.info("os-tool: listening on %s", args.listen)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
