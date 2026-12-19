"""Optional same-machine ASGI adapter. Uses a bounded local queue, no network."""

import asyncio
import hashlib
import hmac
import os
import queue
import re
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path


def location(project):
    if not re.fullmatch("[A-Za-z0-9_-]{1,32}", project):
        raise ValueError("Invalid project name")
    return Path.home() / ".apisentry-studio" / ("events-" + project + ".sqlite3")


def initialize(path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS events(t REAL,method TEXT,path TEXT,client TEXT,status INTEGER,ms REAL,actor TEXT);
        CREATE INDEX IF NOT EXISTS event_time ON events(t);
        CREATE TABLE IF NOT EXISTS stats(id INTEGER PRIMARY KEY, lost INTEGER);
        INSERT OR IGNORE INTO stats VALUES(1,0);
        CREATE TABLE IF NOT EXISTS local_config(id INTEGER PRIMARY KEY, salt BLOB);
        INSERT OR IGNORE INTO local_config VALUES(1,randomblob(32));
        """)
        if "policy" not in {r[1] for r in db.execute("PRAGMA table_info(events)")}:
            try:
                db.execute("ALTER TABLE events ADD COLUMN policy INTEGER")
            except sqlite3.OperationalError:
                if "policy" not in {
                    r[1] for r in db.execute("PRAGMA table_info(events)")
                }:
                    raise
        if os.name == "posix":
            os.chmod(path, 0o600)
        return db.execute("SELECT salt FROM local_config WHERE id=1").fetchone()[0]


def digest(key, value):
    return hmac.new(key, str(value).encode(), hashlib.sha256).hexdigest()[:20]


# Keep common route vocabulary readable. Nonstandard names get per-project labels.
ROUTE_WORDS = frozenset(
    """api auth login logout register health ready orders items products users
accounts customers invoices sessions catalog reports search profile cart checkout files status
events payments reset verify invite token tokens password callback download upload forgot
security history analytics admin organizations projects workspaces teams members roles
orders details addresses billing public private refresh assets data metrics alerts notifications
unmatched""".split()
)


def route_segment(name, key):
    if name in ROUTE_WORDS or re.fullmatch(r"v[0-9]{1,2}", name):
        return name
    if not key:
        return "{value}"
    return "~" + digest(key, "route:" + name)[:12]


def safe_route(scope, key):
    raw = scope.get("path", "").strip("/").split("/")
    template = getattr(scope.get("route"), "path", None)
    if not template:
        return "/unmatched"
    segments = template.strip("/").split("/")
    # Store only a route template and pseudonymous object identifiers.
    if len(segments) != len(raw):
        return "/unmatched"
    for i, name in enumerate(segments):
        if name.startswith("{"):
            if name.strip("{}").split(":")[0].lower().endswith("id"):
                segments[i] = str(int(digest(key, raw[i]), 16))
            else:
                segments[i] = "{value}"
        elif name:
            segments[i] = route_segment(name, key)
    return "/" + "/".join(segments)


def install(app, project="Personal"):
    """Install once on a FastAPI or Starlette app before startup."""
    location(project)
    if getattr(app.state, "_apisentry_installed", False):
        return app
    app.add_middleware(StudioCapture, project=project)
    app.state._apisentry_installed = True
    return app


def flush(app, timeout=5.0):
    """Wait until captured requests before this call have been written locally."""
    if not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("Flush timeout must be a positive number")
    layer = getattr(app, "middleware_stack", None)
    while layer is not None:
        if isinstance(layer, StudioCapture):
            return layer.flush(timeout)
        next_layer = getattr(layer, "app", None)
        if next_layer is layer:
            break
        layer = next_layer
    raise RuntimeError("Start the ASGI application before flushing captured events")


def record_access(request, *, actor_id, allowed, basis="direct"):
    """Record a trusted application decision. This does not enforce it."""
    if type(allowed) is not bool or actor_id is None or not str(actor_id).strip():
        raise ValueError(
            "Expected an authenticated actor and a boolean authorization decision"
        )
    if basis not in ("direct", "shared", "admin") or (
        not allowed and basis != "direct"
    ):
        raise ValueError("Use shared or admin only for explicit grants")
    previous_actor = getattr(request.state, "apisentry_principal", str(actor_id))
    if previous_actor != str(actor_id):
        request.state.apisentry_principal = None
        raise ValueError("Principal changed during authorization")
    request.state.apisentry_principal = str(actor_id)
    request.state.apisentry_basis = basis
    request.state.actor_id = actor_id
    previous = getattr(request.state, "apisentry_allowed", True)
    request.state.apisentry_allowed = allowed and previous is not False


class StudioCapture:
    def __init__(self, app, project="Personal"):
        self.app = app
        self.path = location(project)
        self.key = initialize(self.path)
        self.items = queue.Queue(maxsize=4096)
        self.lost = 0
        self.guard = threading.Lock()
        threading.Thread(target=self.writer, daemon=True).start()

    def flush(self, timeout):
        barrier = _FlushBarrier()
        try:
            self.items.put(barrier, timeout=timeout)
        except queue.Full as exc:
            raise TimeoutError("Timed out waiting to flush captured events") from exc
        if not barrier.done.wait(timeout):
            raise TimeoutError("Timed out waiting to flush captured events")
        if barrier.error is not None:
            raise RuntimeError(
                "Could not write captured events; check local storage"
            ) from barrier.error
        return True

    def writer(self):
        while True:
            try:
                first = self.items.get(timeout=1)
            except queue.Empty:
                with self.guard:
                    if not self.lost:
                        continue
                first = None
            batch = []
            barriers = []
            if isinstance(first, _FlushBarrier):
                barriers.append(first)
            elif first is not None:
                batch.append(first)
            while len(batch) < 128:
                try:
                    item = self.items.get_nowait()
                except queue.Empty:
                    break
                if isinstance(item, _FlushBarrier):
                    barriers.append(item)
                else:
                    batch.append(item)
            with self.guard:
                missing, self.lost = self.lost, 0
            try:
                with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
                    if batch:
                        db.executemany(
                            "INSERT INTO events(t,method,path,client,status,ms,actor,policy) VALUES (?,?,?,?,?,?,?,?)",
                            batch,
                        )
                        db.execute(
                            "DELETE FROM events WHERE t<?", (time.time() - 3600,)
                        )
                    if missing:
                        db.execute(
                            "UPDATE stats SET lost=lost+? WHERE id=1", (missing,)
                        )
            except sqlite3.Error as exc:
                with self.guard:
                    self.lost += missing + len(batch)
                for barrier in barriers:
                    barrier.error = exc
            finally:
                for _ in range(len(batch) + len(barriers)):
                    self.items.task_done()
                for barrier in barriers:
                    barrier.done.set()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":

            async def shutdown(message):
                if message["type"] == "lifespan.shutdown.complete":
                    deadline = time.monotonic() + 5
                    while (
                        self.items.unfinished_tasks or self.lost
                    ) and time.monotonic() < deadline:
                        await asyncio.sleep(0.02)
                    if self.items.unfinished_tasks or self.lost:
                        print(
                            "APISentry shutdown: capture not fully flushed. Check local storage.",
                            flush=True,
                        )
                await send(message)

            return await self.app(scope, receive, shutdown)
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        start = time.perf_counter()
        status = 500

        async def capture(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, capture)
        finally:
            try:
                actor = (scope.get("state") or {}).get("actor_id")
                allowed = (scope.get("state") or {}).get("apisentry_allowed")
                state = scope.get("state") or {}
                decision = None
                if type(allowed) is bool and state.get("apisentry_principal") == str(
                    actor
                ):
                    decision = (
                        {"direct": 1, "shared": 2, "admin": 3}.get(
                            state.get("apisentry_basis")
                        )
                        if allowed
                        else 0
                    )
                peer = (scope.get("client") or (None,))[0]
                self.items.put_nowait(
                    (
                        time.time(),
                        scope.get("method", "OTHER"),
                        safe_route(scope, self.key),
                        digest(self.key, peer) if peer else None,
                        status,
                        1000 * (time.perf_counter() - start),
                        (
                            digest(self.key, actor)
                            if actor is not None and str(actor).strip()
                            else None
                        ),
                        decision,
                    )
                )
            except Exception:
                with self.guard:
                    self.lost += 1


class _FlushBarrier:
    def __init__(self):
        self.done = threading.Event()
        self.error = None
