"""Exercise the relay over disposable loopback TLS before staging."""
import secrets
import socket
import threading
import time
from pathlib import Path
from unittest.mock import patch

import uvicorn
from remote_collector import receiver, flush, sha
from studio_capture import location


def relay(folder, fixture):
    channel, token = secrets.token_hex(16), secrets.token_hex(32)
    cert = folder/"cert.pem"
    with patch.object(Path, "home", return_value=folder):
        app = receiver([dict(project="fixture",channel=channel,sha256=sha(token.encode()),trust=True)])
        fixture["spool"] = location("fixture")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        origin = "https://127.0.0.1:"+str(sock.getsockname()[1])
        server = uvicorn.Server(uvicorn.Config(
            app, ssl_certfile=str(cert), ssl_keyfile=str(folder/"key.pem"),
            log_level="error", proxy_headers=False, access_log=False))
        thread = threading.Thread(target=server.run,kwargs=dict(sockets=[sock]),daemon=True)
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.05)
            assert server.started
            with patch.object(Path, "home", return_value=folder/"sender"):
                args = ("fixture",origin,channel,token,cert)
                assert flush(*args) == dict(sent=1,pending=0,lost=0)
                assert flush(*args)["sent"] == 0
        finally:
            server.should_exit = True
            thread.join(10)
            assert not thread.is_alive()
    print("REMOTE PASS SDK to loopback HTTPS, acknowledged once",flush=True)
