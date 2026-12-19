"""Single-instance workspace gateway. Serve privately behind the supplied TLS proxy."""

from contextlib import asynccontextmanager, closing
from pathlib import Path
from functools import partial
import hashlib, hmac, json, os, re, sqlite3, threading, time
from fastapi import FastAPI, HTTPException, Request, Depends
from fastapi.responses import HTMLResponse
from monitor import Monitor, postgres, demo, INTERVAL
from operations import background, endpoint
from review_gateway import Gateway
from starlette.concurrency import run_in_threadpool

HERE = Path(__file__).parent


def validate(config):
    if not isinstance(config, dict) or not config:
        raise ValueError("No workspaces configured")
    hashes = set()
    projects = set()
    sources = set()
    origins = set()
    for name, c in config.items():
        if not re.fullmatch("[a-z][a-z0-9_-]{0,30}", name):
            raise ValueError("Invalid workspace")
        if "capture_project" in c:
            from studio_capture import location

            project = c["capture_project"]
            location(project)
            if c.get("simulation") or project.lower() in projects:
                raise ValueError("Use a separate SDK project for each database")
            projects.add(project.lower())
        if c.get("simulation") is True:
            if c.get("alerts") or c.get("models") or c.get("dsn"):
                raise ValueError("Simulation cannot send or connect externally")
        else:
            from psycopg.conninfo import conninfo_to_dict

            db = conninfo_to_dict(c["dsn"])
            # Compare equivalent DNS spellings and port values while retaining
            # the existing persisted history fingerprint for upgrades.
            host = db.get("host", "")
            port = db.get("port", "5432")
            if (not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535
                    or "," in host or "hostaddr" in db or "service" in db):
                raise ValueError("Use one explicit PostgreSQL host and port")
            identity = (
                host if host.startswith("/") else host.lower().rstrip("."),
                int(port),
                db.get("dbname"),
            )
            if not all(identity) or identity in sources:
                raise ValueError("Each workspace requires a separate database")
            sources.add(identity)
        if not c.get("keys"):
            raise ValueError("Missing access keys")
        for digest, role in c["keys"].items():
            if (
                not re.fullmatch("[a-f0-9]{64}", digest)
                or digest in hashes
                or role not in ("viewer", "analyst")
            ):
                raise ValueError("Invalid or duplicate key configuration")
            hashes.add(digest)
        if c.get("models"):
            m = c["models"]
            address = endpoint(m["origin"])
            if (
                address.query
                or address.path not in ("", "/")
                or address.netloc.lower() in origins
                or not m["api_key"]
            ):
                raise ValueError("Distinct model origins required")
            origins.add(address.netloc.lower())
        for channel, settings in c.get("alerts", {}).items():
            if channel == "webhook":
                endpoint(settings["url"])
                if len(settings["signing_key"]) < 32:
                    raise ValueError("Webhook signing key is too short")
            elif channel == "email":
                if not all(
                    settings.get(k)
                    for k in ("sender", "recipient", "host", "user", "password")
                ):
                    raise ValueError("Incomplete mail configuration")
            else:
                raise ValueError("Unexpected alert channel")


def build(config, folder, workers=True):
    validate(config)
    if folder.is_symlink():
        raise ValueError("Use a dedicated workspace directory")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    gateways = {name: Gateway(c.get("models")) for name, c in config.items()}
    tenants = {}
    lookup = {}
    for name, c in config.items():
        source = (
            demo if c.get("simulation") is True else partial(postgres, dsn=c["dsn"])
        )
        mode = "Simulation" if source is demo else "PostgreSQL"
        db = folder / (mode + "-" + name + ".sqlite3")
        # Check existing ownership before any migration or file permission change.
        if db.is_symlink():
            raise ValueError("Use a regular workspace file")
        if db.exists() and db.stat().st_size:
            with closing(
                sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)
            ) as prior:
                prior.execute("PRAGMA trusted_schema=OFF")
                metadata = dict(prior.execute("SELECT k,v FROM config"))
            if (
                metadata.get("workspace") != name
                or "backup_workspace" in metadata
            ):
                raise ValueError("History belongs to another workspace or is a backup")
            if ("source" in metadata) != (mode == "PostgreSQL"):
                raise ValueError("Source type mismatch")
            if mode == "PostgreSQL":
                from recovery import source_id

                if metadata["source"] != source_id(c):
                    raise ValueError("Choose a fresh workspace for a different source")
        engine = Monitor(db, source, name, c.get("alerts", {}))
        with closing(engine.connect()) as conn, conn:
            conn.execute("INSERT OR IGNORE INTO config VALUES('workspace',?)", (name,))
            if (
                conn.execute("SELECT v FROM config WHERE k='workspace'").fetchone()[0]
                != name
            ):
                raise ValueError("History belongs to a different workspace")
            if conn.execute(
                "SELECT 1 FROM config WHERE k='backup_workspace'"
            ).fetchone():
                raise ValueError("Restore snapshots through workspace management")
            if (
                mode == "Simulation"
                and conn.execute("SELECT 1 FROM config WHERE k='source'").fetchone()
            ):
                raise ValueError("Source mismatch")
        # Refuse to reuse another configured data source's existing history.
        if mode == "PostgreSQL":
            from psycopg.conninfo import conninfo_to_dict

            target = conninfo_to_dict(c["dsn"])
            fingerprint = hashlib.sha256(
                json.dumps([target.get(k) for k in ("host", "port", "dbname")]).encode()
            ).digest()
            with closing(engine.connect()) as conn, conn:
                conn.execute(
                    "INSERT OR IGNORE INTO config VALUES('source',?)", (fingerprint,)
                )
                if (
                    conn.execute("SELECT v FROM config WHERE k='source'").fetchone()[0]
                    != fingerprint
                ):
                    raise ValueError("Choose a fresh workspace for a different source")
            if "capture_project" in c:
                from bridge import Bridge

                engine.source = Bridge(
                    c["capture_project"], name, fingerprint, c["dsn"]
                )
        tenants[name] = (engine, mode)
        lookup.update({k: (name, role) for k, role in c["keys"].items()})

    def monitor(e, stop):
        while not stop.is_set():
            if time.time() - e.last_attempt >= 5:
                e.scan()
            stop.wait(INTERVAL)

    @asynccontextmanager
    async def lifespan(app):
        stop = threading.Event()
        if workers:
            for name, (e, _) in tenants.items():
                threading.Thread(target=monitor, args=(e, stop), daemon=True).start()
                background(e, config[name], stop)
        try:
            yield
        finally:
            stop.set()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.tenants = tenants
    page = (
        (HERE / "index.html")
        .read_text(encoding="utf-8")
        .replace('data-hosted="no"', 'data-hosted="yes"')
    )

    @app.middleware("http")
    async def secure(request, call_next):
        response = await call_next(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            }
        )
        return response

    def identity(request: Request):
        keys = request.headers.getlist("X-Studio-Key")
        if len(keys) != 1:
            raise HTTPException(401)
        token = keys[0]
        if not 40 <= len(token) <= 160:
            raise HTTPException(401)
        target = lookup.get(hashlib.sha256(token.encode()).hexdigest())
        if not target:
            raise HTTPException(401)
        return target

    def analyst(user=Depends(identity)):
        if user[1] != "analyst":
            raise HTTPException(403)
        return tenants[user[0]][0]

    @app.get("/", response_class=HTMLResponse)
    def index():
        return page

    @app.get("/healthz")
    def health():
        return {"ok": True}

    @app.get("/readyz")
    def ready(user=Depends(identity)):
        # Only the caller's workspace. Liveness alone cannot prove fresh data.
        engine, mode = tenants[user[0]]
        try:
            with closing(engine.connect()) as db:
                latest = db.execute("SELECT max(t) FROM runs").fetchone()[0]
            if (
                engine.problem
                or engine.last_success is None
                or latest != engine.last_success
                or not -60 <= time.time() - latest <= 150
            ):
                raise HTTPException(503, "No recent successful scan")
        except sqlite3.Error:
            raise HTTPException(503, "History unavailable") from None
        return {"ready": True, "mode": mode, "end": latest}

    @app.get("/snapshot")
    def snapshot(user=Depends(identity)):
        name, role = user
        engine, mode = tenants[name]
        return dict(
            engine.snapshot(),
            capture=getattr(engine.source, "health", None),
            name=name,
            role=role,
            mode=mode,
            models_enabled=bool(config[name].get("models")),
            review_enabled=bool(config[name].get("models")) and role == "analyst",
        )

    @app.post("/review/{check}")
    async def review(check: str, request: Request, user=Depends(identity)):
        if user[1] != "analyst":
            raise HTTPException(403)
        raw = bytearray()
        async for part in request.stream():
            if len(raw) + len(part) > 262144:
                raise HTTPException(413)
            raw.extend(part)
        return await run_in_threadpool(gateways[user[0]].run, check, raw)

    @app.post("/scan")
    def scan(engine=Depends(analyst)):
        if time.time() - engine.last_attempt < 5 or engine.lock.locked():
            raise HTTPException(429)
        return {"ok": engine.scan()}

    @app.post("/incident/{ident}/{state}")
    def change(ident: str, state: str, engine=Depends(analyst)):
        if not re.fullmatch("[a-f0-9]{12}", ident) or not engine.change(ident, state):
            raise HTTPException(404)
        return {"ok": True}

    return app


def create_app():
    try:
        path = Path(os.getenv("STUDIO_CONFIG", "workspaces.json"))
        return build(
            json.loads(path.read_text(encoding="utf-8")),
            Path(os.getenv("STUDIO_DATA", "data")),
        )
    except Exception:
        raise RuntimeError(
            "Cannot initialize Studio. Check workspace settings and storage."
        ) from None
