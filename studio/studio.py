"""Run with Python 3.10+. Only listens on the local machine."""

import argparse
import json
import os
import re
import secrets
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from monitor import Monitor, postgres, demo, INTERVAL, WINDOW, CAP
from contextlib import closing
import sqlite3
from studio_capture import location, initialize


class CaptureSource:
    def __init__(self, project):
        self.path = location(project)
        initialize(self.path)
        self.lost = 0

    def __call__(self, end):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM events WHERE t<?", (end - 3600,))
            self.lost = db.execute("SELECT lost FROM stats WHERE id=1").fetchone()[0]
            return db.execute(
                "SELECT * FROM events WHERE t>=? AND t<? ORDER BY t DESC LIMIT ?",
                (end - WINDOW, end, CAP + 1),
            ).fetchall()


ROOT = Path(__file__).resolve().parent


def build_server(engine, name, mode):
    token = secrets.token_urlsafe(32)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, code, data, html=False):
            body = data if html else json.dumps(data).encode()
            self.send_response(code)
            self.send_header(
                "Content-Type",
                "text/html; charset=utf-8" if html else "application/json",
            )
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; frame-ancestors 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'",
            )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def dispatch(self):
            if (
                self.headers.get("Host") != host
                or self.headers.get("Origin", origin) != origin
            ):
                return self.reply(403, {})
            if self.command == "GET" and self.path == "/":
                return self.reply(200, (ROOT / "index.html").read_bytes(), True)
            if not secrets.compare_digest(
                self.headers.get("X-Studio-Key", "").encode(), token.encode()
            ):
                return self.reply(401, {})
            if self.command == "GET" and self.path == "/snapshot":
                return self.reply(
                    200,
                    dict(
                        engine.snapshot(),
                        name=name,
                        mode=mode,
                        lost=getattr(engine.source, "lost", 0),
                    ),
                )
            if self.command == "POST":
                if self.path == "/scan":
                    if time.time() - engine.last_attempt < 5 or engine.lock.locked():
                        return self.reply(429, {})
                    engine.scan()
                    return self.reply(200, {"ok": not engine.problem})
                match = re.fullmatch(
                    r"/incident/([a-f0-9]{12})/(Open|Acknowledged|Resolved)", self.path
                )
                if match:
                    return self.reply(200, {"ok": engine.change(*match.groups())})
            self.reply(404, {})

        def do_GET(self):
            try:
                self.dispatch()
            except Exception:
                self.reply(500, {"error": "Studio could not complete this operation."})

        do_POST = do_GET

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    host = f"127.0.0.1:{server.server_port}"
    origin = "http://" + host
    return server, origin + "/#" + token


def main():
    parser = argparse.ArgumentParser()
    sources = parser.add_mutually_exclusive_group()
    sources.add_argument(
        "--capture", action="store_true", help="Read local ASGI traffic"
    )
    sources.add_argument(
        "--live", action="store_true", help="Read APISentry PostgreSQL traffic"
    )
    parser.add_argument("--project", default="Personal")
    args = parser.parse_args()
    if not re.fullmatch("[A-Za-z0-9_-]{1,32}", args.project):
        parser.error("Choose a short project slug.")
    if args.live and not os.environ.get("APISENTRY_READ_DSN"):
        from getpass import getpass
        import sys

        if not sys.stdin.isatty():
            parser.error("Set APISENTRY_READ_DSN for live monitoring.")
        dsn = getpass(
            "Read-only PostgreSQL DSN (hidden, used for this run only): "
        ).strip()
        if not dsn:
            parser.error("Missing connection. No demo substitution in live mode.")
        os.environ["APISENTRY_READ_DSN"] = dsn
    mode = "PostgreSQL" if args.live else ("Capture" if args.capture else "Simulation")
    if args.live:
        import importlib.util

        if not importlib.util.find_spec("psycopg"):
            parser.error(
                'Install the optional driver with python -m pip install "psycopg[binary]>=3.1,<4"'
            )
    if os.name == "posix":
        os.umask(0o077)
    folder = Path.home() / ".apisentry-studio"
    folder.mkdir(exist_ok=True, mode=0o700)
    engine = Monitor(
        folder / (mode + "-" + args.project + ".sqlite3"),
        (
            postgres
            if args.live
            else (CaptureSource(args.project) if args.capture else demo)
        ),
    )
    server, url = build_server(engine, args.project, mode)
    stop = threading.Event()

    def monitor():
        while not stop.wait(INTERVAL):
            if time.time() - engine.last_attempt >= 5:
                engine.scan()

    engine.scan()
    threading.Thread(target=monitor, daemon=True).start()
    print("APISentry Studio |", mode, "|", args.project, "| Ctrl+C to stop")
    print("Local session link. Keep private.\n" + url)
    webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.server_close()


if __name__ == "__main__":
    main()
