"""Single-instance workspace gateway. Serve privately behind the supplied TLS proxy."""

from contextlib import asynccontextmanager
from pathlib import Path
from functools import partial
import hashlib, hmac, json, os, re, threading, time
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
            identity = (
                db.get("host", "").lower(),
                db.get("port", "5432"),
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
        engine = Monitor(db, source, name, c.get("alerts", {}))
        # Refuse to reuse another configured data source's existing history.
        if mode == "PostgreSQL":
            from psycopg.conninfo import conninfo_to_dict
            from contextlib import closing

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
        token = request.headers.get("X-Studio-Key", "")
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
