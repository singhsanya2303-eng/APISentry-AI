"""Called only by verify_postgres with a freshly migrated disposable database."""

import hashlib, http.client, json, os, secrets, shutil, socket, ssl, subprocess, sys, tempfile, time
from pathlib import Path
from contextlib import closing, contextmanager
import psycopg
from psycopg import sql
from verify_notifications import certificate

STUDIO = Path(__file__).resolve().parents[1] / "studio"


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextmanager
def service(cmd, env, log=None, cwd=STUDIO):
    with subprocess.Popen(cmd, cwd=cwd, env=env, stderr=log) as proc:
        try:
            yield
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()


def rehearse(options, restart_cluster=None):
    sdk = restart_cluster is not None
    if options["host"] != "127.0.0.1" or options["user"] != "batch_admin":
        raise ValueError("Only the temporary cluster is supported")
    caddy = shutil.which("caddy")
    if not caddy:
        raise RuntimeError("Install Caddy 2 on PATH")
    with tempfile.TemporaryDirectory() as tmp, psycopg.connect(
        dbname="empty_trial", **options
    ) as db:
        folder = Path(tmp)
        cert, key = certificate(folder)
        password = secrets.token_hex(32)
        if sdk:
            db.close()  # The SDK test restarts PostgreSQL.
            from verify_sdk_staging import prepare, verify
            fixture = prepare(options, folder)
            token = fixture["alpha"]
            cfg = folder / "workspaces.json"
        else:
            db.execute(
                sql.SQL("CREATE ROLE trial_reader LOGIN PASSWORD {}").format(
                    sql.Literal(password)
                )
            )
            grant = "GRANT SELECT ON public.api_traffic_logs TO trial_reader"
            db.execute(grant)

            def insert(i):
                db.execute(
                    """INSERT INTO public.api_traffic_logs
                (request_id,timestamp,method,path,client_ip,status_code,response_time_ms,query_params)
                VALUES (%s,now()-interval '2 seconds','GET','/fixture/1','192.0.2.1',200,4,'{}')""",
                    (f"trial-{i}",),
                )

            insert(1)
            dsn = psycopg.conninfo.make_conninfo(
                host="127.0.0.1",
                port=options["port"],
                user="trial_reader",
                password=password,
                dbname="empty_trial",
            )
            token = secrets.token_hex(32)
            cfg = folder / "workspaces.json"
            cfg.write_text(
                json.dumps(
                    {
                        "trial": {
                            "dsn": dsn,
                            "keys": {hashlib.sha256(token.encode()).hexdigest(): "analyst"},
                        }
                    }
                )
            )
        backend, proxy = port(), port()
        while proxy == backend:
            proxy = port()
        site = (STUDIO / "Caddyfile").read_text()
        site = site.replace(
            "{$STUDIO_DOMAIN} {",
            f'https://127.0.0.1:{proxy} {{\n    bind 127.0.0.1\n    tls "{cert}" "{key}"',
        ).replace("studio:8080", f"127.0.0.1:{backend}")
        if "bind 127.0.0.1" not in site or "studio:8080" in site:
            raise RuntimeError("Unexpected proxy template")
        config = folder / "Caddyfile"
        config.write_text(site.replace("{", "{\n admin off\n auto_https off", 1))
        env = {
            k: os.environ[k]
            for k in ("PATH", "LANG", "SYSTEMROOT", "LD_LIBRARY_PATH")
            if k in os.environ
        }
        env.update(
            HOME=tmp,
            XDG_CONFIG_HOME=tmp,
            XDG_DATA_HOME=tmp,
            STUDIO_CONFIG=str(cfg),
            STUDIO_DATA=str(folder / "history"),
        )
        ctx = ssl.create_default_context(cafile=str(cert))

        def request(path, auth=True, credential=token):
            with closing(
                http.client.HTTPSConnection("127.0.0.1", proxy, context=ctx, timeout=4)
            ) as conn:
                conn.request(
                    "POST" if path == "/scan" else "GET",
                    path,
                    headers={"X-Studio-Key": credential} if auth else {},
                )
                r = conn.getresponse()
                body = r.read()
                if r.status == 502:
                    return 502, {}
                assert r.getheader("Strict-Transport-Security") == "max-age=86400"
                assert password.encode() not in body and token.encode() not in body
                if sdk:
                    assert all(value.encode() not in body for value in fixture["sensitive"])
                return r.status, json.loads(body)

        def wait(path, expected):
            for _ in range(90):
                try:
                    status, body = request(path)
                    if status == expected:
                        return body
                except (ConnectionRefusedError, ConnectionResetError):
                    pass
                time.sleep(0.2)
            raise RuntimeError(f"{path} did not reach {expected}")

        app = [
            sys.executable,
            "-m",
            "uvicorn",
            "hosted:create_app",
            "--factory",
            "--host",
            "127.0.0.1",
            "--port",
            str(backend),
            "--no-access-log",
        ]
        rollback = "--rollback" in sys.argv
        if rollback:
            from recovery import checked_copy, local_file

            import zipfile
            import io

            archive = None
            if os.environ.get("STUDIO_RC1_ZIP"):
                raw = Path(os.environ["STUDIO_RC1_ZIP"]).read_bytes()
                if (
                    hashlib.sha256(raw).hexdigest()
                    != "f6f445cf507c36f70af623dd0e7f31336b64ab38e3db7e4d6701117e003efe56"
                ):
                    raise ValueError("RC1 archive checksum mismatch")
                archive = io.BytesIO(raw)
            prior = folder / "previous"
            prior.mkdir()
            for filename in (
                "hosted.py",
                "monitor.py",
                "bridge.py",
                "operations.py",
                "review_gateway.py",
                "recovery.py",
                "studio_capture.py",
                "index.html",
            ):
                if archive is not None:
                    with zipfile.ZipFile(archive) as package:
                        (prior / filename).write_bytes(
                            package.read("APISentry-AI/studio/" + filename)
                        )
                    continue
                blob = subprocess.check_output(
                    [
                        "git",
                        "show",
                        "5eb7f8543a52888b3f06720f9a89c33a8fdd139c:studio/" + filename,
                    ],
                    cwd=STUDIO,
                )
                (prior / filename).write_bytes(blob)
        logs = folder / "proxy.log"
        with logs.open("wb") as output, service(
            [caddy, "run", "--config", str(config), "--adapter", "caddyfile"],
            env,
            output,
        ):
            wait("/readyz", 502)
            if sdk:
                env["USERPROFILE"] = tmp
                def restart():
                    clean = restart_cluster(folder)
                    if clean:
                        env.update(HOME=str(clean), USERPROFILE=str(clean),
                                   STUDIO_DATA=str(clean/"history"))
                        fixture["spool"] = clean/".apisentry-studio"/fixture["spool"].name
                        fixture["restored"] = clean
                with (folder / "studio.log").open("wb") as app_log:
                    verify(options, fixture, request, wait, lambda: service(app, env, app_log), restart)
                output.flush()
                for log in (logs, folder / "studio.log"):
                    contents = log.read_bytes()
                    assert all(value.encode() not in contents for value in fixture["sensitive"])
                print("PRIVACY PASS rotated viewer, rejected old key, no private markers in captured logs")
                return
            with service(app, env):
                first = wait("/readyz", 200)
                assert (
                    first["mode"] == "PostgreSQL"
                    and abs(time.time() - first["end"]) < 15
                )
                assert request("/snapshot", False)[0] == 401
                assert request("/snapshot")[1]["current"]["count"] == 1
                db.execute("REVOKE SELECT ON public.api_traffic_logs FROM trial_reader")
                assert wait("/scan", 200)["ok"] is False
                assert (
                    request("/readyz")[0] == 503
                    and request("/healthz", False)[0] == 200
                )
                db.execute(grant)
                insert(2)
                assert wait("/scan", 200)["ok"]
                recovered = wait("/readyz", 200)
                assert request("/snapshot")[1]["current"]["count"] == 2
                last_good = time.monotonic()
            if rollback:
                wait("/readyz", 502)
                unavailable = time.monotonic()
                workspace = {"dsn": dsn}
                source = local_file(folder / "history", "trial", workspace)
                backup = folder / "snapshot" / "trial.sqlite3"
                target = local_file(folder / "restored", "trial", workspace)
                checked_copy(source, backup, "trial", workspace)
                start = time.monotonic()
                checked_copy(backup, target, "trial", workspace, restore=True)
                restore_ms = 1000 * (time.monotonic() - start)
                insert(3)
                # Cutoffs use integer seconds. Require a new bucket, including the wait in downtime.
                time.sleep(max(0, recovered["end"] + 1.01 - time.time()))
                with service(app, dict(env, STUDIO_DATA=str(target.parent)), cwd=prior):
                    for _ in range(100):
                        status, info = request("/readyz")
                        if status == 200 and info["end"] > recovered["end"]:
                            break
                        time.sleep(0.15)
                    else:
                        raise RuntimeError(
                            "Previous build did not produce a fresh scan"
                        )
                    restored = request("/snapshot")[1]
                    assert restored["current"]["count"] == 3
                    assert first["end"] in [row["end"] for row in restored["history"]]
                    now = time.monotonic()
                    print(
                        "ROLLBACK",
                        json.dumps(
                            dict(
                                previous="5eb7f85",
                                restore_ms=round(restore_ms, 2),
                                first_502_to_verified_s=round(now - unavailable, 3),
                                last_good_to_verified_s=round(now - last_good, 3),
                                records=3,
                            )
                        ),
                    )
            time.sleep(1.1)
            with service(app, env):
                assert wait("/readyz", 200)["end"] > recovered["end"]
                data = request("/snapshot")[1]
                assert data["current"]["count"] == (3 if rollback else 2) and first[
                    "end"
                ] in [row["end"] for row in data["history"]]
        assert token.encode() not in logs.read_bytes()
        assert b"http.log.error" in logs.read_bytes()
        print(
            "STAGING PASS Caddy TLS, HSTS, 401, PostgreSQL 1 -> 2, failure 503, liveness 200, restart + retained history"
        )
