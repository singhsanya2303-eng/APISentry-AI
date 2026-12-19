"""Rehearse Alembic and policy persistence only on a newly created local cluster."""

from pathlib import Path
import os, secrets, shutil, socket, subprocess, sys, tempfile

import psycopg

ROOT = Path(__file__).resolve().parents[1]
BASE = "0001_baseline_existing_schema"
HEAD = "0004_revoked_tokens"


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def signature(db):
    with db.cursor() as c:
        c.execute(
            "SELECT tablename,indexname,indexdef FROM pg_indexes WHERE schemaname='public' ORDER BY 1,2"
        )
        indexes = c.fetchall()
        c.execute(
            "SELECT table_name,column_name,data_type,is_nullable FROM information_schema.columns WHERE table_schema='public' ORDER BY 1,2"
        )
        return indexes, c.fetchall()


def verify(env, host, port, password, restart_cluster):
    options = dict(
        host=host,
        port=port,
        user="batch_admin",
        password=password,
        autocommit=True,
        connect_timeout=5,
    )
    with psycopg.connect(dbname="postgres", **options) as admin:
        print("Disposable PostgreSQL", admin.info.server_version, flush=True)
        if "--load" in sys.argv:
            require(
                160000 <= admin.info.server_version < 170000,
                "The isolated load check requires PostgreSQL 16",
            )
        admin.execute("CREATE DATABASE empty_trial")
        admin.execute("CREATE DATABASE apisentry_gateb_retry")

    def migrate(direction, revision):
        subprocess.run(
            [sys.executable, "-m", "alembic", direction, revision],
            cwd=ROOT / "backend",
            env=env,
            check=True,
        )

    if "--load" in sys.argv:
        with psycopg.connect(dbname="postgres", **options) as admin:
            admin.execute("CREATE DATABASE studio_load_trial")
        env["DATABASE_URL"] = (
            f"postgresql+psycopg://batch_admin:{password}@{host}:{port}/studio_load_trial"
        )
        migrate("upgrade", "head")
        env.update(
            PYTHONPATH=os.pathsep.join([str(ROOT / "backend"), str(ROOT / "studio")]),
            ENVIRONMENT="test",
            AUTO_CREATE_SCHEMA="false",
            API_KEY=secrets.token_hex(32),
            JWT_SECRET_KEY=secrets.token_hex(32),
        )
        subprocess.run(
            [sys.executable, "scripts/verify_load.py"], cwd=ROOT, env=env, check=True
        )
        return

    if "--remote" in sys.argv and "--sdk-staging" not in sys.argv:
        raise SystemExit("Use --sdk-staging --remote together")
    if "--restore-drill" in sys.argv and "--sdk-staging" not in sys.argv:
        raise SystemExit("Use --sdk-staging --restore-drill together")
    if "--sdk-staging" in sys.argv:
        require(__debug__, "Run staging without Python optimization")
        for name in ("empty_trial", "apisentry_gateb_retry"):
            env["DATABASE_URL"] = (
                f"postgresql+psycopg://batch_admin:{password}@{host}:{port}/{name}"
            )
            migrate("upgrade", "head")
        sys.path.insert(0, str(ROOT / "studio"))
        from verify_staging import rehearse

        rehearse(options, restart_cluster=restart_cluster)
        return

    if "--staging" in sys.argv:
        env["DATABASE_URL"] = (
            f"postgresql+psycopg://batch_admin:{password}@{host}:{port}/empty_trial"
        )
        migrate("upgrade", "head")
        sys.path.insert(0, str(ROOT / "studio"))
        from verify_staging import rehearse

        rehearse(options)
        return

    for name in ("empty_trial", "apisentry_gateb_retry"):
        env["DATABASE_URL"] = (
            f"postgresql+psycopg://batch_admin:{password}@{host}:{port}/{name}"
        )
        with psycopg.connect(dbname=name, **options) as db:
            if name == "empty_trial":
                migrate("upgrade", "head")
                fresh = signature(db)
                require(
                    len({c[0] for c in fresh[1]}) == 9,
                    "Unexpected empty database schema",
                )
                require(
                    db.execute("SELECT version_num FROM alembic_version").fetchone()
                    == (HEAD,),
                    "Wrong head",
                )
                print("Fresh upgrade verified", flush=True)
                continue
            migrate("upgrade", BASE)
            db.execute(
                """INSERT INTO users(email,username,hashed_password,role,is_active,created_at,updated_at)
            VALUES ('fixture@example.invalid','sample','not-a-login','viewer',true,now(),now())"""
            )
            db.execute(
                """INSERT INTO api_traffic_logs(request_id,timestamp,method,path,query_params,client_ip,status_code,response_time_ms,actor_id)
            SELECT 'fixture-'||n,now(),'GET','/items/'||n,'{}','192.0.2.1',200,5,'sample' FROM generate_series(1,32) n"""
            )

            def rows():
                return [
                    db.execute("SELECT * FROM " + table + " ORDER BY id").fetchall()
                    for table in ("users", "api_traffic_logs")
                ]

            initial = rows()
            baseline = signature(db)
            for direction, revision, expected in [
                ("upgrade", "head", fresh),
                ("downgrade", BASE, baseline),
                ("upgrade", "head", fresh),
            ]:
                migrate(direction, revision)
                require(rows() == initial, "Seeded records changed")
                require(signature(db) == expected, "Schema or index drift")
                print(
                    direction,
                    revision,
                    "preserved baseline rows and expected indexes",
                    flush=True,
                )
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pytest",
                    "-q",
                    "--tb=short",
                    "backend/tests/test_mitigation_policy_lifecycle_persistence.py",
                ],
                cwd=ROOT,
                env=env,
                check=True,
            )
            require(rows() == initial, "Persistence suite changed original rows")
            env.update(
                AUTO_CREATE_SCHEMA="false",
                ENVIRONMENT="test",
                API_KEY=secrets.token_hex(32),
                JWT_SECRET_KEY=secrets.token_hex(32),
                BATCH1_TEMP_CLUSTER="yes",
            )
            subprocess.run(
                [sys.executable, "scripts/verify_app.py"], cwd=ROOT, env=env, check=True
            )

            env["PYTHONPATH"] = os.pathsep.join(
                [str(ROOT / "backend"), str(ROOT / "studio")]
            )
            subprocess.run(
                [sys.executable, "scripts/verify_bridge.py"],
                cwd=ROOT,
                env=env,
                check=True,
            )
            if "--browser" in sys.argv:
                subprocess.run(
                    [sys.executable, "scripts/verify_browser.py"],
                    cwd=ROOT,
                    env=env,
                    check=True,
                )


def main():
    configured_tools = os.environ.get("PG_BIN")
    initdb_name = "initdb.exe" if os.name == "nt" else "initdb"
    pg_ctl_name = "pg_ctl.exe" if os.name == "nt" else "pg_ctl"
    discovered_initdb = shutil.which("initdb")
    tools = Path(
        configured_tools
        or (Path(discovered_initdb).parent if discovered_initdb else ".")
    )
    initdb = tools / initdb_name
    pg_ctl = tools / pg_ctl_name
    require(initdb.is_file(), "Set PG_BIN to PostgreSQL 16 binaries")
    require(pg_ctl.is_file(), f"Missing PostgreSQL control binary: {pg_ctl_name}")
    tools = tools.resolve()
    host = "127.0.0.1"
    with socket.socket() as sock:
        sock.bind((host, 0))
        port = sock.getsockname()[1]
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("PG", "DATABASE_", "POSTGRES_", "MW4B_PG", "APISENTRY_"))
    }
    if "APISENTRY_FRONTEND_DIST" in os.environ:
        env["APISENTRY_FRONTEND_DIST"] = os.environ["APISENTRY_FRONTEND_DIST"]
    env.update(
        PYTHONPATH=str(ROOT / "backend"),
        MW4B_PG_HOST=host,
        MW4B_PG_PORT=str(port),
        MW4B_PG_DATABASE="apisentry_gateb_retry",
        OMP_NUM_THREADS="1",
        OPENBLAS_NUM_THREADS="1",
    )
    with tempfile.TemporaryDirectory(prefix="studio-pg-") as folder:
        path = Path(folder)
        pw = path / "pw"
        password = secrets.token_hex(24)
        pw.write_text(password + "\n")
        data = str(path / "cluster")
        subprocess.run(
            [
                str(initdb),
                "-D",
                data,
                "-U",
                "batch_admin",
                "--encoding=UTF8",
                "--locale=C",
                "--auth=scram-sha-256",
                "--pwfile=" + str(pw),
            ],
            check=True,
            env=env,
            stdout=subprocess.DEVNULL,
        )
        pw.unlink()
        ctl = [str(pg_ctl), "-D", data, "-w"]
        server_options = f"-h {host} -p {port}"
        if os.name != "nt":
            server_options += " -c unix_socket_directories=''"
        subprocess.run(
            ctl
            + [
                "-l",
                str(path / "log"),
                "-o",
                server_options,
                "start",
            ],
            check=True,
            env=env,
        )

        def restart_cluster(home):
            if "--restore-drill" in sys.argv:
                from restore_trial import recover
                subprocess.run(ctl + ["-m", "fast", "stop"], env=env, check=True)
                try:
                    clean = recover(Path(data), home)
                except Exception:
                    subprocess.run(ctl + ["-l", str(path / "log"), "-o", server_options, "start"], env=env, check=True)
                    raise
                ctl[2] = str(clean / "cluster")
                subprocess.run(ctl + ["-l", str(path / "log"), "-o", server_options, "start"], env=env, check=True)
                return clean
            # Only the disposable cluster created above, with its original bind options.
            subprocess.run(
                ctl + ["-l", str(path / "log"), "-o", server_options, "-m", "fast", "restart"],
                check=True, env=env, timeout=90,
            )

        try:
            verify(env, host, port, password, restart_cluster)
        finally:
            if (Path(ctl[2]) / "postmaster.pid").exists():
                subprocess.run(ctl + ["-m", "fast", "stop"], env=env, check=True)


if __name__ == "__main__":
    main()
