"""Launch a disposable gateway on loopback, including when the preferred port is busy."""

import hashlib, json, os, secrets, subprocess, sys, tempfile, time, unittest
from pathlib import Path
from urllib.request import Request, build_opener, ProxyHandler
from launcher import reserve


class Boot(unittest.TestCase):
    def test_login_on_fallback_port(self):
        with tempfile.TemporaryDirectory() as tmp, reserve() as busy:
            root = Path(tmp)
            key = secrets.token_urlsafe(36)
            config = root / "settings.json"
            config.write_text(
                json.dumps(
                    {
                        "verify": {
                            "simulation": True,
                            "keys": {
                                hashlib.sha256(key.encode()).hexdigest(): "analyst"
                            },
                        }
                    }
                )
            )
            env = dict(
                os.environ,
                STUDIO_CONFIG=str(config),
                STUDIO_DATA=str(root / "data"),
                PYTHONUNBUFFERED="1",
            )
            logfile = root / "log"
            with logfile.open("wb") as log:
                proc = subprocess.Popen(
                    [sys.executable, "launcher.py", "--inside", "--no-browser"],
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    env=env,
                    cwd=Path(__file__).resolve().parent,
                )
                try:
                    deadline = time.monotonic() + 20
                    while time.monotonic() < deadline:
                        self.assertIsNone(proc.poll(), "Gateway exited during startup")
                        lines = logfile.read_text(errors="replace").splitlines()
                        msg = next(
                            (
                                line
                                for line in lines
                                if line.startswith("Available local port ")
                            ),
                            None,
                        )
                        if msg and "Application startup complete." in " ".join(lines):
                            port = int(msg.split()[-1])
                            self.assertNotEqual(port, busy.getsockname()[1])
                            url = f"http://127.0.0.1:{port}"
                            client = build_opener(ProxyHandler({}))
                            try:
                                with client.open(
                                    url + "/healthz", timeout=2
                                ) as response:
                                    self.assertTrue(json.load(response)["ok"])
                            except OSError:
                                time.sleep(0.1)
                                continue
                            with client.open(
                                Request(
                                    url + "/snapshot", headers={"X-Studio-Key": key}
                                ),
                                timeout=4,
                            ) as response:
                                state = json.load(response)
                                self.assertEqual(
                                    (state["name"], state["role"]),
                                    ("verify", "analyst"),
                                )
                            break
                        time.sleep(0.1)
                    else:
                        self.fail("Gateway failed to become ready")
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
            self.assertNotIn(key, logfile.read_text(errors="replace"))
