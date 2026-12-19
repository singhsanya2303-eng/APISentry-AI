"""Loopback-only TLS rehearsal using a temporary simulation and persistent history."""

from pathlib import Path
import argparse, hashlib, http.client, json, os, secrets, socket, ssl, subprocess, sys, tempfile, time
from contextlib import closing, contextmanager
from verify_notifications import certificate

ROOT = Path(__file__).resolve().parent


def docker(*args):
    return subprocess.check_output(["docker", *args], cwd=ROOT, text=True).strip()


@contextmanager
def runtime(folder, tag, container, volume):
    if container:
        port = 8443
    else:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
    base = "/trial" if container else str(folder)
    cmd = [
        "hosted:create_app",
        "--factory",
        "--host",
        "0.0.0.0" if container else "127.0.0.1",
        "--port",
        str(port),
        "--ssl-keyfile",
        base + "/key.pem",
        "--ssl-certfile",
        base + "/cert.pem",
        "--no-access-log",
    ]
    if container:
        docker(
            "run",
            "--detach",
            "--name",
            tag,
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--mount",
            f"type=volume,source={volume},target=/data",
            "--mount",
            f"type=bind,source={folder},target=/trial,readonly",
            "-e",
            "STUDIO_CONFIG=/trial/config.json",
            "-p",
            f"127.0.0.1::{port}",
            tag,
            "uvicorn",
            *cmd,
        )
        try:
            mapping = docker("port", tag, f"{port}/tcp")
            host_port = int(mapping.rsplit(":", 1)[1])
            if not 1 <= host_port <= 65535:
                raise RuntimeError("Docker returned an invalid mapped TLS port")
            yield host_port
        finally:
            try:
                docker("stop", "--time", "15", tag)
            finally:
                docker("rm", "-f", tag)
    else:
        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", *cmd],
            cwd=ROOT,
            env=dict(
                os.environ,
                STUDIO_CONFIG=str(folder / "config.json"),
                STUDIO_DATA=str(folder / "history"),
            ),
        )
        try:
            yield port
        finally:
            proc.terminate()
            proc.wait(timeout=10)


def verify(container=False):
    tag = "studio-trial-" + secrets.token_hex(8)
    token = secrets.token_urlsafe(36)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp) / "fixture"
        folder.mkdir()
        if container:
            folder.chmod(0o755)
        cert, key = certificate(folder)
        ctx = ssl.create_default_context(cafile=str(cert))
        config = folder / "config.json"
        config.write_text(
            json.dumps(
                {
                    "trial": {
                        "simulation": True,
                        "keys": {hashlib.sha256(token.encode()).hexdigest(): "viewer"},
                    }
                }
            )
        )
        if container:
            # Only these temporary fixture files inside a private temp directory.
            for f in (cert, key, config):
                f.chmod(0o644)
            docker("build", "-t", tag, ".")
        volumes = [tag + suffix for suffix in ("-original", "-backup", "-restored")]
        created = []
        try:
            if container:
                for name in volumes:
                    docker("volume", "create", name)
                    created.append(name)
                    docker(
                        "run",
                        "--rm",
                        "--network=none",
                        "--read-only",
                        "--cap-drop=ALL",
                        "--security-opt=no-new-privileges",
                        "--mount",
                        f"type=volume,source={name},target=/data",
                        tag,
                        "python",
                        "-c",
                        "from pathlib import Path; import os; assert os.geteuid()==10001; p=Path('/data/.apisentry-studio/release-check'); p.parent.mkdir(parents=True,exist_ok=True); p.write_text('ok'); p.unlink()",
                    )
            for trial in range(2):
                if trial:
                    if container:
                        for i, mode in enumerate(("backup", "restore")):
                            docker("run", "--rm", "--network=none", "--read-only",
                                   "--cap-drop=ALL", "--security-opt=no-new-privileges",
                                   "-v", volumes[i]+":/incoming:ro", "-v", volumes[i+1]+":/data",
                                   tag, "python", "restore_fixture.py", mode)
                    else:
                        from restore_fixture import transfer
                        history = folder / "history"
                        transfer(history, folder / "backup", False)
                        history.rename(folder / "original")
                        transfer(folder / "backup", history, True)
                with runtime(folder, tag, container, volumes[2*trial]) as port:

                    def get(path, auth=True):
                        with closing(
                            http.client.HTTPSConnection(
                                "127.0.0.1", port, context=ctx, timeout=3
                            )
                        ) as conn:
                            conn.request(
                                "GET",
                                path,
                                headers={"X-Studio-Key": token} if auth else {},
                            )
                            r = conn.getresponse()
                            return r.status, json.loads(r.read())

                    for _ in range(100):
                        try:
                            status, info = get("/readyz")
                            if status == 200:
                                break
                        except ConnectionRefusedError:
                            pass
                        except ConnectionResetError:
                            pass
                        except ssl.SSLEOFError:
                            pass
                        time.sleep(0.2)
                    else:
                        details = ""
                        if container:
                            logs = subprocess.run(
                                ["docker", "logs", "--tail", "80", tag],
                                cwd=ROOT,
                                capture_output=True,
                                text=True,
                                check=False,
                            )
                            details = "\nContainer logs:\n" + (
                                logs.stdout + logs.stderr
                            )[-12000:]
                        raise RuntimeError(
                            "TLS service did not become ready after 20 seconds."
                            + details
                        )
                    assert get("/healthz", False) == (200, {"ok": True})
                    assert get("/readyz", False)[0] == 401
                    assert info["mode"] == "Simulation"
                    status, data = get("/snapshot")
                    assert status == 200 and data["name"] == "trial"
                    if not trial:
                        first = info["end"]
                        time.sleep(1.1)
                    else:
                        assert info["end"] > first and first in [
                            x["end"] for x in data["history"]
                        ]
            print(
                "TLS, authenticated readiness, fresh scan and restored history passed",
                "Docker" if container else "process",
            )
        finally:
            if container:
                for name in created:
                    docker("volume", "rm", name)
                docker("image", "rm", tag)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--docker", action="store_true")
    verify(parser.parse_args().docker)
