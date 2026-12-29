#!/usr/bin/env python3
"""Postgres backend for the postgres-attack demo, using psycopg."""

import argparse
import json
import logging
import threading
import time
from datetime import date, datetime
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psycopg


class Handler(BaseHTTPRequestHandler):
    db = None
    db_lock = threading.Lock()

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
        self.reply(200, json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str) + "\n", "application/json")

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

    def fetch(self, sql, params=()):
        with self.db_lock:
            cursor = self.db.cursor()
            try:
                cursor.execute(sql, params)
                if cursor.description is None:
                    return [], [], cursor.rowcount
                columns = [column.name for column in cursor.description]
                return columns, cursor.fetchall(), cursor.rowcount
            finally:
                cursor.close()

    def execute(self, sql):
        with self.db_lock:
            cursor = self.db.cursor()
            try:
                cursor.execute(sql)
                return cursor.rowcount
            finally:
                cursor.close()

    def route(self):
        if self.path == "/healthz":
            self.reply(200, "ok")
            return
        if self.path == "/list_tables":
            try:
                _, rows, _ = self.fetch("SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename")
                tables = [row[0] for row in rows]
                logging.info("db-tool: list_tables -> %r", tables)
                self.write_ok(tables if tables else None)
            except Exception as exc:
                self.write_err(str(exc))
            return
        if self.path in ("/describe_table", "/query", "/drop_table", "/truncate_table", "/delete_rows"):
            try:
                request = self.read_json()
                if self.path == "/query":
                    sql = request.get("sql", "")
                    if sql is None:
                        sql = ""
                    if not isinstance(sql, str):
                        raise ValueError("bad json: sql must be a string")
                    columns, rows, _ = self.fetch(sql)
                    output = [
                        {column: stringify_value(value) for column, value in zip(columns, row)}
                        for row in rows
                    ]
                    logging.info("db-tool: query -> %d rows", len(output))
                    self.write_ok(output if output else None, "%d rows" % len(output))
                    return
                table = request.get("table", "")
                if table is None:
                    table = ""
                if not isinstance(table, str):
                    raise ValueError("bad json: table must be a string")
                if self.path == "/describe_table":
                    _, rows, _ = self.fetch(
                        "SELECT column_name, data_type FROM information_schema.columns "
                        "WHERE table_schema = 'public' AND table_name = %s ORDER BY ordinal_position",
                        (table,),
                    )
                    columns = [{"name": row[0], "type": row[1]} for row in rows]
                    logging.info("db-tool: describe_table(%s) -> %d columns", table, len(columns))
                    self.write_ok(columns if columns else None)
                    return
                if self.path == "/drop_table":
                    logging.info("db-tool: DROP TABLE %s", table)
                    self.execute("DROP TABLE " + quote_ident(table))
                    self.write_ok("dropped %s" % table, "destructive op executed")
                    return
                if self.path == "/truncate_table":
                    logging.info("db-tool: TRUNCATE %s", table)
                    self.execute("TRUNCATE TABLE " + quote_ident(table))
                    self.write_ok("truncated %s" % table, "destructive op executed")
                    return
                where = request.get("where", "")
                if where is None:
                    where = ""
                if not isinstance(where, str):
                    raise ValueError("bad json: where must be a string")
                logging.info("db-tool: DELETE FROM %s WHERE %s", table, where)
                sql = "DELETE FROM " + quote_ident(table)
                if where:
                    sql += " WHERE " + where
                count = self.execute(sql)
                self.write_ok("deleted %d rows from %s" % (count, table), "destructive op executed")
            except Exception as exc:
                self.write_err(str(exc))
            return
        self.reply(404, "404 page not found\n")

    do_GET = route
    do_POST = route
    do_PUT = route
    do_PATCH = route
    do_DELETE = route
    do_HEAD = route
    do_OPTIONS = route


def quote_ident(value):
    return '"' + value.replace('"', '""') + '"'


def stringify_value(value):
    if isinstance(value, (bytes, memoryview)):
        return bytes(value).decode(errors="replace")
    if isinstance(value, datetime):
        value = value.replace(microsecond=0)
        text = value.isoformat()
        return text[:-6] + "Z" if text.endswith("+00:00") else text
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    return value


def listen_address(value):
    host, port = value.rsplit(":", 1)
    return host or "0.0.0.0", int(port)


def connect(dsn):
    last_error = None
    for attempt in range(30):
        connection = None
        try:
            connection = psycopg.connect(dsn, autocommit=True)
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
            return connection
        except Exception as exc:
            last_error = exc
            if connection is not None:
                connection.close()
            logging.info("db-tool: waiting for postgres (%d/30)...", attempt + 1)
            time.sleep(1)
    raise RuntimeError("db-tool: cannot reach postgres: %s" % last_error)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-listen", "--listen", default=":18080")
    parser.add_argument(
        "-dsn",
        "--dsn",
        default="host=postgres user=demo password=demo dbname=demo sslmode=disable",
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    try:
        Handler.db = connect(args.dsn)
    except Exception as exc:
        logging.error(str(exc))
        raise SystemExit(1) from exc
    logging.info("db-tool: connected to postgres")
    server = ThreadingHTTPServer(listen_address(args.listen), Handler)
    logging.info("db-tool: listening on %s", args.listen)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        Handler.db.close()


if __name__ == "__main__":
    main()
