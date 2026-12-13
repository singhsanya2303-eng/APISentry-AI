"""Local Windows launcher and offline preflight. Never log config values."""

import importlib
import importlib.metadata
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import webbrowser

ROOT = Path(__file__).resolve().parent


def dependencies():
    missing = []
    for line in (ROOT / "requirements-hosted.txt").read_text().splitlines():
        package, version = line.split("==")
        name = package.split("[")[0]
        try:
            importlib.import_module(name)
            if importlib.metadata.version(name) != version:
                missing.append(name)
        except Exception:
            missing.append(name)
    return missing


def inspect_config(path):
    if not path.exists():
        return "NEW", "Run Start-Workspaces.cmd for first-time setup."
    try:
        from hosted import validate

        cfg = json.loads(path.read_text(encoding="utf-8"))
        validate(cfg)
        live = sum(bool(w.get("dsn")) for w in cfg.values())
        reviews = sum(bool(w.get("models")) for w in cfg.values())
        return (
            "OK",
            f"{len(cfg)} workspaces, {live} live sources, {reviews} review APIs configured.",
        )
    except Exception:
        return (
            "FAIL",
            "Check workspace JSON, distinct databases, keys and HTTPS settings.",
        )


def reserve():
    for port in range(8787, 8798):
        sock = socket.socket()
        try:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            sock.bind(("127.0.0.1", port))
            return sock
        except OSError:
            sock.close()
    raise RuntimeError("No free port")


def main():
    os.chdir(ROOT)
    check = "--check" in sys.argv
    if sys.version_info < (3, 10):
        print("Install Python 3.12 and reopen the launcher.")
        return 1
    print("Python", sys.version.split()[0])
    for name in (
        "index.html",
        "hosted.py",
        "operations.py",
        "monitor.py",
        "review_gateway.py",
        "requirements-hosted.txt",
        "configure.py",
    ):
        if not Path(name).is_file():
            print("Missing", name, "- extract the complete ZIP into a fresh folder.")
            return 1
    if not check and "--inside" not in sys.argv and "--after-install" not in sys.argv:
        exe = (
            ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        )
        if not exe.is_file():
            subprocess.run([sys.executable, "-m", "venv", ".venv"], check=True)
        return subprocess.call([str(exe), "launcher.py", "--inside"] + sys.argv[1:])
    missing = dependencies()
    if missing:
        print("Missing or mismatched packages:", ", ".join(missing))
        if check or "--after-install" in sys.argv:
            print("Run Start-Workspaces.cmd to install the pinned packages.")
            return 1
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "-r", "requirements-hosted.txt"],
            check=True,
        )
        return subprocess.call(
            [sys.executable, "launcher.py", "--after-install"] + sys.argv[1:]
        )
    try:
        sock = reserve()
    except RuntimeError:
        print("Ports 8787-8797 unavailable. Close unused local servers.")
        return 1
    with sock:
        port = sock.getsockname()[1]
        print("Available local port", port)
        path = Path(os.getenv("STUDIO_CONFIG", "workspaces.json"))
        if not check and not path.exists() and "STUDIO_CONFIG" not in os.environ:
            subprocess.run([sys.executable, "configure.py"], check=True)
        state, info = inspect_config(path)
        print(state, info)
        if check or state != "OK":
            return int(state == "FAIL" or (state == "NEW" and not check))
        import uvicorn

        url = f"http://127.0.0.1:{port}"
        server = uvicorn.Server(
            uvicorn.Config(
                "hosted:create_app",
                factory=True,
                host="127.0.0.1",
                port=port,
                access_log=False,
                proxy_headers=False,
                workers=1,
            )
        )

        def open_ready():
            for _ in range(300):
                if server.started:
                    webbrowser.open(url)
                    return
                if server.should_exit:
                    return
                threading.Event().wait(0.1)

        print("Open", url, "and sign in. Ctrl+C stops the server.")
        if "--no-browser" not in sys.argv:
            threading.Thread(target=open_ready, daemon=True).start()
        sock.setblocking(False)
        server.run(sockets=[sock])
        return int(not server.started)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        pass
    except Exception:
        print("Startup failed. Check folder permissions and run Check-Setup.cmd.")
        sys.exit(1)
