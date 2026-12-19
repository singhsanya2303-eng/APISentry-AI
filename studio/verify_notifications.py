"""Disposable TLS receivers. Never reads workspace settings or contacts a provider."""

import hashlib, hmac, json, os, secrets, socketserver, ssl, subprocess, tempfile, threading
from contextlib import closing, ExitStack
from pathlib import Path
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler, HTTPServer
from monitor import Monitor, demo
from operations import enqueue, dispatch


def certificate(root):
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


def verify():
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        cert, key = certificate(root)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        stack.enter_context(patch.dict(os.environ, SSL_CERT_FILE=str(cert)))
        signing = secrets.token_hex(24)
        hooks, messages = [], []

        class Hook(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                expected = (
                    "sha256="
                    + hmac.new(signing.encode(), body, hashlib.sha256).hexdigest()
                )
                assert hmac.compare_digest(
                    self.headers["X-APISentry-Signature"], expected
                )
                assert json.loads(body)["event"] == self.headers["Idempotency-Key"]
                hooks.append(body)
                self.send_response(503 if len(hooks) == 1 else 204)
                self.end_headers()

        class Mail(socketserver.StreamRequestHandler):
            def handle(self):
                self.connection.settimeout(5)

                def send(line):
                    self.wfile.write(line + b"\r\n")

                send(b"220 localhost")
                while line := self.rfile.readline():
                    cmd = line.split()[0].upper()
                    if cmd == b"EHLO":
                        send(b"250-localhost\r\n250 AUTH PLAIN")
                    elif cmd == b"AUTH":
                        send(b"235 ok")
                    elif cmd == b"MAIL":
                        send(b"250 ok")
                    elif cmd == b"RCPT":
                        assert b"test@receiver.invalid" in line
                        send(b"250 ok")
                    elif cmd == b"DATA":
                        send(b"354 start")
                        body = []
                        while (part := self.rfile.readline()) and part != b".\r\n":
                            body.append(part)
                        messages.append(b"".join(body))
                        if len(messages) == 3:
                            return
                        send(b"451 retry" if len(messages) == 1 else b"250 accepted")
                    elif cmd == b"QUIT":
                        send(b"221 bye")
                        return
                    elif cmd == b"RSET":
                        send(b"250 reset")
                    else:
                        send(b"500 unsupported")

        def start(cls, handler):
            server = stack.enter_context(cls(("127.0.0.1", 0), handler))
            server.socket = context.wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
            return server.server_address[1]

        settings = dict(
            webhook=dict(
                url=f"https://127.0.0.1:{start(HTTPServer,Hook)}/test",
                signing_key=signing,
            ),
            email=dict(
                host="127.0.0.1",
                port=start(socketserver.TCPServer, Mail),
                user="test",
                password=secrets.token_hex(12),
                sender="studio@sender.invalid",
                recipient="test@receiver.invalid",
            ),
        )
        engine = Monitor(root / "outbox.db", demo)

        def states():
            with closing(engine.connect()) as db:
                return sorted(
                    db.execute("SELECT status,attempts FROM outbox").fetchall()
                )

        with closing(engine.connect()) as db, db:
            enqueue(db, settings, "trial", 100, ["Object access"])
        dispatch(engine, settings, 100)
        dispatch(engine, settings, 159)
        assert states() == [("pending", 1)] * 2
        engine = Monitor(root / "outbox.db", demo)
        dispatch(engine, settings, 160)
        assert states() == [("sent", 2)] * 2
        assert len(hooks) == len(messages) == 2 and hooks[0] == hooks[1]
        assert all(json.loads(hooks[0])["event"].encode() in body for body in messages)
        with closing(engine.connect()) as db, db:
            enqueue(db, ["email"], "trial", 200, ["Server errors"])
        dispatch(engine, settings, 200)
        dispatch(engine, settings, 1000)
        assert len(messages) == 3 and states() == [
            ("sent", 2),
            ("sent", 2),
            ("uncertain", 1),
        ]
        print(
            "TLS webhook and SMTP passed. 503/451, retry after restart, stable event and uncertain handoff without replay."
        )


if __name__ == "__main__":
    verify()
