"""Optional one-way SDK relay. Use a dedicated server project per source."""
import asyncio
import hashlib
import http.client
import json
import os
import re
import sqlite3
import ssl
import time
from pathlib import Path
from contextlib import closing
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from bridge import Bridge
from studio_capture import ROUTE_WORDS, initialize, location

LIMIT = 128 * 1024
BATCH = 100
SQLITE_BUSY_TIMEOUT = 15


def sha(data):
    return hashlib.sha256(data).hexdigest()


def hexstr(value, n):
    return isinstance(value, str) and bool(re.fullmatch("[0-9a-f]{%d}" % n, value))


def valid(row, now):
    if not isinstance(row, list) or len(row) != 9:
        return False
    uid, t, method, path, peer, status, ms, actor, policy = row
    return (
        hexstr(uid, 32)
        and type(t) in (float, int) and now-3600 <= t <= now+10
        and method in ("GET","POST","PUT","DELETE","PATCH","OPTIONS","HEAD","OTHER")
        and isinstance(path, str) and path.startswith("/") and len(path) <= 500
        and all(s in ROUTE_WORDS or s in ("{value}", "") or
                re.fullmatch(r"v[0-9]{1,2}|~[a-f0-9]{12}|[0-9]{1,25}", s)
                for s in path.split("/"))
        and all(v is None or hexstr(v, 20) for v in (peer, actor))
        and type(status) is int and 100 <= status <= 599
        and type(ms) in (int,float) and 0 <= ms <= 86400000
        and (policy is None or (actor and type(policy) is int and 0 <= policy <= 3))
    )


class Inbox:
    def __init__(self, project, channel, *, budget=3000, capacity=10000, trust=False):
        if not hexstr(channel, 32) or type(trust) is not bool or any(
            type(n) is not int or n < 1 for n in (budget,capacity)
        ):
            raise ValueError("Invalid receiver settings")
        self.path = location(project)
        self.channel, self.budget, self.capacity, self.trust = channel, budget, capacity, trust
        if self.path.is_symlink():
            raise ValueError("Unsafe spool")
        initialize(self.path)
        with self.connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS relay(id INTEGER PRIMARY KEY,channel TEXT,minute INTEGER,used INTEGER)")
            db.execute("CREATE TABLE IF NOT EXISTS receipts(uid TEXT PRIMARY KEY,hash TEXT,stamp REAL)")
            db.execute("CREATE INDEX IF NOT EXISTS expiry ON receipts(stamp)")
            binding = db.execute("SELECT channel FROM relay WHERE id=1").fetchone()
            if binding is None:
                if db.execute("SELECT 1 FROM events LIMIT 1").fetchone():
                    raise ValueError("Use a new dedicated project")
                db.execute("INSERT INTO relay VALUES(1,?,0,0)", (channel,))
            elif binding != (channel,):
                raise ValueError("Receiver project already assigned")

    def connect(self):
        return closing(sqlite3.connect(self.path.as_uri()+"?mode=rw", uri=True, timeout=SQLITE_BUSY_TIMEOUT))

    def accept(self, rows):
        with self.connect() as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = time.time()
            if not all(valid(row, now) for row in rows):
                raise HTTPException(422)
            minute = int(now // 60)
            last, used = db.execute("SELECT minute,used FROM relay WHERE id=1 AND channel=?",
                                    (self.channel,)).fetchone()
            used = (used if last == minute else 0) + len(rows)
            if used > self.budget:
                raise HTTPException(429, headers={"Retry-After":str(60-int(now)%60)})
            db.execute("UPDATE relay SET minute=?,used=? WHERE id=1", (minute,used))
            db.execute("DELETE FROM receipts WHERE stamp<?", (now-3600,))
            ready = any(r[1]=="sent" for r in db.execute("PRAGMA table_info(events)"))
            if ready:
                db.execute("DELETE FROM events WHERE sent=1 AND t<?", (now-3600,))
            pending = db.execute("SELECT count(*) FROM events" + (" WHERE sent=0" if ready else "")).fetchone()[0]
            for row in rows:
                uid = row[0]
                signature = sha(json.dumps(row, separators=(",",":")).encode())
                previous = db.execute("SELECT hash FROM receipts WHERE uid=?", (uid,)).fetchone()
                if previous:
                    if previous != (signature,):
                        raise HTTPException(409)
                    continue
                pending += 1
                if pending > self.capacity:
                    raise HTTPException(429, headers={"Retry-After":"15"})
                db.execute("INSERT INTO receipts VALUES(?,?,?)", (uid,signature,row[1]))
                db.execute("INSERT INTO events(t,method,path,client,status,ms,actor,policy) VALUES(?,?,?,?,?,?,?,?)",
                           (*row[1:7],row[7] if self.trust else None,row[8] if self.trust else None))


def receiver(config):
    if not isinstance(config,list) or not config:
        raise ValueError("Missing receivers")
    targets = {}
    for item in config:
        fingerprint = item["sha256"]
        if not hexstr(fingerprint,64) or fingerprint in targets or any(
            other.channel == item["channel"] or other.path.name.lower() == location(item["project"]).name.lower()
            for other in targets.values()
        ):
            raise ValueError("Duplicate or invalid receiver")
        targets[fingerprint] = Inbox(**{k:v for k,v in item.items() if k!="sha256"})
    app = FastAPI(openapi_url=None,docs_url=None,redoc_url=None,redirect_slashes=False)

    @app.post("/v1/events")
    async def ingest(request: Request):
        if request.url.scheme != "https":
            raise HTTPException(400)
        headers = request.headers.getlist("authorization")
        token = headers[0].removeprefix("Bearer ") if len(headers)==1 else ""
        target = targets.get(sha(token.encode()))
        if not target or not hexstr(token,64) or headers[0] != "Bearer "+token:
            raise HTTPException(401)
        if request.headers.get("content-type") != "application/json":
            raise HTTPException(415)
        data = bytearray()
        async for part in request.stream():
            if len(data)+len(part)>LIMIT:
                raise HTTPException(413)
            data.extend(part)
        try:
            batch = json.loads(data)
        except (ValueError,RecursionError):
            raise HTTPException(400)
        if not isinstance(batch,list) or len(batch)!=2 or batch[0]!=target.channel:
            raise HTTPException(403)
        rows = batch[1]
        if not isinstance(rows,list) or not 1<=len(rows)<=BATCH:
            raise HTTPException(422)
        try:
            await asyncio.to_thread(target.accept,rows)
        except sqlite3.Error:
            raise HTTPException(503) from None
        return {"accepted":sha(data)}

    return app


def configured():
    path = os.getenv("APISENTRY_RECEIVER_FILE")
    if path:
        if "APISENTRY_RECEIVERS" in os.environ:
            raise ValueError("Ambiguous relay configuration")
        return receiver(json.loads(Path(path).read_text(encoding="utf8")))
    return receiver(json.loads(os.environ["APISENTRY_RECEIVERS"]))


class Backpressure(OSError):
    """Do not mark the SDK batch sent. Retry with fewer rows."""


def flush(project, origin, channel, token, cafile=None, limit=BATCH):
    if type(limit) is not int or not 1 <= limit <= BATCH:
        raise ValueError("Invalid batch size")
    url = urlsplit(origin)
    if (url.scheme!="https" or not url.hostname or url.username is not None
            or url.path not in ("","/") or url.query or url.fragment
            or not hexstr(channel,32) or not hexstr(token,64)):
        raise ValueError("Invalid HTTPS origin, channel or credential")
    ctx = ssl.create_default_context(cafile=cafile)
    queue = Bridge(project,"remote-"+channel,hashlib.sha256(origin.encode()).digest(),None)
    rows,total,lost,_ = queue.pending()
    selected = rows[:limit]
    if selected:
        if any(not valid(list(row),time.time()) for row in selected):
            raise ValueError("Inspect expired or invalid SDK rows locally")
        body = json.dumps([channel,selected],allow_nan=False,separators=(",",":")).encode()
        with closing(http.client.HTTPSConnection(url.hostname,url.port,timeout=8,context=ctx)) as conn:
            conn.request("POST","/v1/events",body,{"Authorization":"Bearer "+token,"Content-Type":"application/json"})
            response = conn.getresponse()
            if response.status == 429:
                raise Backpressure()
            if response.status != 200 or json.loads(response.read(256)) != {"accepted":sha(body)}:
                raise OSError("Unconfirmed delivery",response.status)
        with closing(sqlite3.connect(queue.path)) as db, db:
            db.executemany("UPDATE events SET sent=1 WHERE delivery_id=?",[(r[0],) for r in selected])
    return dict(sent=len(selected),pending=total-len(selected),lost=lost)


if __name__ == "__main__":
    delay, limit = 1, BATCH
    while True:
        try:
            state = flush(*(os.environ["APISENTRY_"+k] for k in ("PROJECT","ORIGIN","CHANNEL","TOKEN")),
                          cafile=os.getenv("APISENTRY_CA"), limit=limit)
            print(json.dumps(state),flush=True)
            delay = 1 if state["pending"] else 5
            limit = min(BATCH,limit*2)
        except Backpressure:
            limit = max(1,limit//2)
            delay = min(60,delay*2)
            print("Receiver busy, retry limit",limit,"delay",delay,flush=True)
        except (OSError, sqlite3.Error, http.client.HTTPException, ValueError) as exc:
            delay = min(60,delay*2)
            print("Delivery paused",type(exc).__name__,"retry seconds",delay,flush=True)
        time.sleep(delay)
