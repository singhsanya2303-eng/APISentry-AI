"""Local monitoring engine. No requests are made to monitored endpoints."""

import hashlib
import hmac
import json
import math
import os
import random
import re
import secrets
import sqlite3
import threading
import time
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from studio_capture import route_segment

WINDOW = 900
CAP = 10000
INTERVAL = 60
RULES = {
    "Policy mismatch": (
        "High",
        "The application recorded a denied object decision with a successful response. Check the authorization path and whether sensitive data was returned.",
    ),
    "Object access": (
        "High",
        "Compare the actor's permissions with the objects accessed. Check for approved bulk workflows.",
    ),
    "Access denials": (
        "Medium",
        "Check account state and client configuration. Distinguish expired sessions from repeated unauthorized access.",
    ),
    "Request burst": (
        "Medium",
        "Compare the client volume with its expected quota and scheduled jobs.",
    ),
    "Server errors": (
        "High",
        "Review server traces and recent deployments for this route.",
    ),
    "Slow responses": (
        "Medium",
        "Check database timings, downstream latency and the request queue.",
    ),
}
IDENT = re.compile(r"(?:[0-9]+|[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12})")


def normalize(path, key=None):
    parts = path.split("?")[0].split("#")[0].strip("/").split("/")
    route = []
    obj = None
    for i, part in enumerate(parts):
        if IDENT.fullmatch(part):
            route.append("{id}")
            if i == len(parts) - 1 and i:
                obj = part.lower()
        elif part:
            route.append(
                part if part in ("{id}", "{value}") else route_segment(part, key)
            )
    return "/" + "/".join(route), obj


def demo(end):
    # Stable data for a given minute. Repeated refreshes cannot inflate traffic.
    rng = random.Random(end // 60)
    paths = [
        "orders",
        "products",
        "invoices",
        "customers",
        "sessions",
        "catalog",
        "reports",
    ]
    rows = []
    for minute in range(15):
        n = [35, 51, 43, 69, 56, 73, 90, 62, 86, 122, 104, 156, 81, 65, 48][minute]
        for _ in range(n):
            i = rng.randrange(len(paths))
            path = "/api/v1/" + paths[i]
            who = rng.randrange(60)
            if i in (0, 2, 3):
                path += "/" + str(who + 100)
            status = 200
            ms = rng.randrange(30, 190)
            if i == 6:
                ms += 1150
            if i == 1 and minute >= 9 and rng.random() < 0.5:
                status = 503
            if i == 4 and minute >= 8 and rng.random() < 0.6:
                who, status = 77, 401
            rows.append(
                (
                    end - 900 + minute * 60 + rng.randrange(60),
                    "POST" if i == 4 else "GET",
                    path,
                    "demo-" + str(who),
                    status,
                    ms,
                    "member-" + str(who) if status == 200 else None,
                )
            )
    for i in range(6):
        rows.append(
            (
                end - 30 + i,
                "GET",
                "/api/v1/orders/" + str(i + 1),
                "demo-83",
                200,
                85,
                "member-83",
            )
        )
    for i in range(130):
        rows.append(
            (end - 180 + i % 45, "GET", "/api/v1/catalog", "demo-92", 200, 102, None)
        )
    return sorted(rows)


def signed_decision(secret, uid, row, decision):
    if type(decision) is not int or decision not in range(4):
        return "studio"
    ts, verb, path, peer, status, ms, actor = row
    data = json.dumps(
        [
            "studio-access-v1",
            uid,
            datetime.fromtimestamp(ts, timezone.utc).isoformat(),
            verb,
            path,
            peer,
            status,
            float(ms),
            actor,
            decision,
        ],
        separators=(",", ":"),
    )
    return (
        "sdk1."
        + str(decision)
        + "."
        + hmac.new(secret, data.encode(), "sha256").hexdigest()
    )


def verify_decision(secret, uid, row, tag):
    if (
        not secret
        or not isinstance(tag, str)
        or not re.fullmatch(r"sdk1\.[0-3]\.[a-f0-9]{64}", tag)
    ):
        return None
    decision = int(tag[5])
    return (
        decision
        if hmac.compare_digest(tag, signed_decision(secret, uid, row, decision))
        else None
    )


def postgres(end, dsn=None, sdk_key=None):
    import psycopg

    dsn = (dsn or os.environ["APISENTRY_READ_DSN"]).replace(
        "postgresql+psycopg://", "postgresql://", 1
    )
    with psycopg.connect(dsn, connect_timeout=5) as db:
        db.execute("SET TRANSACTION READ ONLY")
        db.execute("SET LOCAL statement_timeout = '8s'")
        rows = db.execute(
            """
            SELECT extract(epoch FROM timestamp)::float8, method, path, client_ip,
                   status_code, response_time_ms, actor_id,request_id,user_agent
            FROM public.api_traffic_logs
            WHERE timestamp >= %s AND timestamp < %s
            ORDER BY timestamp DESC, id DESC LIMIT %s
        """,
            (
                datetime.fromtimestamp(end - WINDOW, timezone.utc),
                datetime.fromtimestamp(end, timezone.utc),
                CAP + 1,
            ),
        ).fetchall()
        return [r[:7] + (verify_decision(sdk_key, r[7], r[:7], r[8]),) for r in rows]


def percentile(values):
    return round(sorted(values)[math.ceil(0.95 * len(values)) - 1]) if values else None


def analyze(rows, end, key):
    def alias(s):
        return hmac.new(key, str(s).encode(), hashlib.sha256).hexdigest()[:12]

    rates, failures, objects = Counter(), Counter(), defaultdict(set)
    measures = defaultdict(list)
    errors = Counter()
    series = [[0, 0] for _ in range(15)]
    times = []
    missing = invalid = 0
    denied_success = Counter()
    checked = 0
    decisions = dict.fromkeys(
        ("denied", "direct", "shared", "admin", "missingIdentity", "unverified"), 0
    )
    for ts, method, path, ip, code, ms, actor, *extra in rows[:CAP]:
        if not (
            ts
            and end - WINDOW <= ts < end
            and isinstance(path, str)
            and path.startswith("/")
            and isinstance(code, int)
            and 100 <= code < 600
            and isinstance(ms, (int, float))
            and math.isfinite(ms)
            and ms >= 0
        ):
            invalid += 1
            continue
        normalized, obj = normalize(path, key)
        verb = (
            method
            if method in {"GET", "PUT", "POST", "PATCH", "DELETE", "OPTIONS", "HEAD"}
            else "OTHER"
        )
        route = verb + " " + normalized
        index = int((ts - (end - WINDOW)) // 60)
        series[index][0] += 1
        times.append(ms)
        measures[route].append(ms)
        if code >= 500:
            errors[route] += 1
            series[index][1] += 1
        if ip and ip not in ("unknown", "0.0.0.0"):
            client = alias("client:" + ip)
            rates[client, route, index] += 1
            if code in (401, 403):
                failures[client, route] += 1
        identified = actor is not None and bool(str(actor).strip())
        policy = (
            extra[0]
            if extra and type(extra[0]) is int and extra[0] in range(4) and identified
            else None
        )
        if policy is None:
            decisions["unverified" if identified else "missingIdentity"] += 1
        else:
            decisions[("denied", "direct", "shared", "admin")[policy]] += 1
            checked += 1
            if policy == 0 and 200 <= code < 300:
                denied_success[alias("actor:" + str(actor)), route] += 1
        if obj:
            if not identified:
                missing += 1
            elif policy is None and verb == "GET" and 200 <= code < 300:
                objects[alias("actor:" + str(actor).strip()), route].add(obj)
    findings = []

    def flag(kind, subject, route, value, unit):
        level, advice = RULES[kind]
        findings.append(
            dict(
                id=alias(json.dumps([kind, subject, route])),
                kind=kind,
                level=level,
                subject=subject,
                route=route,
                value=value,
                unit=unit,
                advice=advice,
            )
        )

    for (who, route), n in denied_success.items():
        flag("Policy mismatch", who, route, n, "denied decisions with 2xx")
    for (who, route), ids in objects.items():
        if len(ids) >= 3:
            flag("Object access", who, route, len(ids), "distinct objects")
    for (who, route), n in failures.items():
        if n >= 8:
            flag("Access denials", who, route, n, "denied requests")
    peaks = Counter()
    for (who, route, _), n in rates.items():
        peaks[who, route] = max(peaks[who, route], n)
    for (who, route), n in peaks.items():
        if n >= 120:
            flag("Request burst", who, route, n, "requests in a minute")
    inventory = []
    for route, values in measures.items():
        p95 = percentile(values)
        n = len(values)
        inventory.append(dict(route=route, count=n, errors=errors[route], p95=p95))
        if errors[route] >= 5 and errors[route] / n >= 0.05:
            flag("Server errors", "", route, errors[route], "5xx responses")
        if n >= 20 and p95 >= 1000:
            flag("Slow responses", "", route, p95, "ms p95")
    return dict(
        end=end,
        count=len(times),
        errors=sum(errors.values()),
        p95=percentile(times),
        missing=missing,
        invalid=invalid,
        checked=checked,
        decisions=decisions,
        truncated=len(rows) > CAP,
        series=series,
        routes=sorted(inventory, key=lambda r: -r["count"]),
        findings=findings,
    )


def protect_history(db):
    """Upgrade legacy route labels inside the transaction that opens the history."""
    if db.execute("SELECT 1 FROM config WHERE k='private_routes_v1'").fetchone():
        return
    key = db.execute("SELECT v FROM config WHERE k='salt'").fetchone()[0]

    def clean(route):
        method, _, path = route.partition(" ")
        return method + " " + normalize(path, key)[0]

    for table, field, where in [
        ("inventory", "route", ""),
        ("daily_keys", "item", "WHERE category='route'"),
    ]:
        for rowid, label in db.execute(
            f"SELECT rowid,{field} FROM {table} {where}"
        ).fetchall():
            redacted = clean(label)
            if label != redacted:
                db.execute(
                    f"UPDATE OR REPLACE {table} SET {field}=? WHERE rowid=?",
                    (redacted, rowid),
                )
    for table in ("runs", "incidents"):
        for rowid, raw in db.execute(f"SELECT rowid,data FROM {table}").fetchall():
            payload = json.loads(raw)
            entries = (
                [payload]
                if table == "incidents"
                else payload["routes"] + payload["findings"]
            )
            for entry in entries:
                entry["route"] = clean(entry["route"])
            db.execute(
                f"UPDATE {table} SET data=? WHERE rowid=?", (json.dumps(payload), rowid)
            )
    db.execute("INSERT INTO config VALUES('private_routes_v1',1)")


class Monitor:
    def __init__(self, file, source, workspace="Personal", channels=()):
        self.workspace = workspace
        self.channels = tuple(channels)
        self.file, self.source, self.lock = file, source, threading.Lock()
        if Path(file).is_symlink():
            raise ValueError("History must be a regular file")
        if os.name == "posix":
            fd = os.open(file, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            try:
                if os.fstat(fd).st_nlink != 1:
                    raise ValueError("Shared history file")
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
        self.problem = None
        self.last_attempt = 0
        self.last_success = None
        with closing(self.connect()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS scan_gaps(t INTEGER PRIMARY KEY, seconds INTEGER);
                CREATE TABLE IF NOT EXISTS daily_scans(t INTEGER PRIMARY KEY,day TEXT,requests INTEGER,errors INTEGER,partial INTEGER,checked INTEGER);
                CREATE INDEX IF NOT EXISTS daily_date ON daily_scans(day);
                CREATE TABLE IF NOT EXISTS daily_keys(day TEXT,category TEXT,item TEXT,PRIMARY KEY(day,category,item));
                CREATE TABLE IF NOT EXISTS inventory(route TEXT PRIMARY KEY,first INTEGER,last INTEGER,peak INTEGER);
                CREATE TABLE IF NOT EXISTS models(t INTEGER, name TEXT, summary TEXT, PRIMARY KEY(t,name));
                CREATE TABLE IF NOT EXISTS outbox(event TEXT,channel TEXT,body TEXT,due INTEGER,attempts INTEGER DEFAULT 0,status TEXT DEFAULT 'pending',PRIMARY KEY(event,channel));
                CREATE TABLE IF NOT EXISTS config(k TEXT PRIMARY KEY,v BLOB);
                CREATE TABLE IF NOT EXISTS runs(t INTEGER PRIMARY KEY, data TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, first INTEGER, last INTEGER,
                    state TEXT, data TEXT);
                CREATE TABLE IF NOT EXISTS changes(t INTEGER, id TEXT, state TEXT);
            """)
            db.execute(
                "INSERT OR IGNORE INTO config VALUES('salt',?)",
                (secrets.token_bytes(32),),
            )
            protect_history(db)
            self.key = db.execute("SELECT v FROM config WHERE k='salt'").fetchone()[0]

            failure = db.execute(
                "SELECT v FROM config WHERE k='failed_scan'"
            ).fetchone()
            if failure:
                self.problem = "Previous scan failed. Retry and verify coverage."
                self.last_attempt = int(failure[0])

    def connect(self):
        return sqlite3.connect(self.file, timeout=8)

    def scan(self, end=None):
        if not self.lock.acquire(False):
            return False
        try:
            end = end if end is not None else math.ceil(time.time())
            self.last_attempt = end
            result = analyze(self.source(end), end, self.key)
            with closing(self.connect()) as db, db:
                last = db.execute("SELECT max(t) FROM runs").fetchone()[0]
                if last is not None and end - last > INTERVAL * 2:
                    db.execute(
                        "INSERT OR IGNORE INTO scan_gaps VALUES(?,?)", (end, end - last)
                    )
                db.execute("DELETE FROM scan_gaps WHERE t<?", (end - 86400 * 7,))
                db.execute("DELETE FROM config WHERE k='failed_scan'")
                db.execute(
                    "INSERT OR REPLACE INTO runs VALUES(?,?)", (end, json.dumps(result))
                )
                day = datetime.fromtimestamp(end, timezone.utc).date().isoformat()
                cutoff = (
                    datetime.fromtimestamp(end - 29 * 86400, timezone.utc)
                    .date()
                    .isoformat()
                )
                db.execute(
                    "INSERT OR REPLACE INTO daily_scans VALUES(?,?,?,?,?,?)",
                    (
                        end,
                        day,
                        result["count"],
                        result["errors"],
                        int(bool(result["truncated"] or result["invalid"])),
                        result["checked"],
                    ),
                )
                db.execute("DELETE FROM daily_scans WHERE day<?", (cutoff,))
                db.execute("DELETE FROM daily_keys WHERE day<?", (cutoff,))
                db.execute("DELETE FROM inventory WHERE last<?", (end - 30 * 86400,))
                db.executemany(
                    "INSERT INTO inventory VALUES(?,?,?,?) ON CONFLICT(route) DO UPDATE SET first=min(first,excluded.first),last=max(last,excluded.last),peak=max(peak,excluded.peak)",
                    [(r["route"], end, end, r["count"]) for r in result["routes"]],
                )
                db.execute(
                    "DELETE FROM inventory WHERE route IN (SELECT route FROM inventory ORDER BY last DESC,peak DESC,route LIMIT -1 OFFSET 2000)"
                )
                db.executemany(
                    "INSERT OR IGNORE INTO daily_keys VALUES(?,?,?)",
                    [(day, "route", r["route"]) for r in result["routes"]]
                    + [(day, item["level"], item["id"]) for item in result["findings"]],
                )
                new_high = []
                for item in result["findings"]:
                    ident = item["id"]
                    old = db.execute(
                        "SELECT last,state FROM incidents WHERE id=?", (ident,)
                    ).fetchone()
                    # Reopen after a full quiet window, not on the next overlapping poll.
                    fresh = not old or end - old[0] > WINDOW
                    if fresh:
                        if item["level"] == "High":
                            new_high.append(item["kind"])
                        db.execute(
                            "INSERT OR REPLACE INTO incidents VALUES(?,?,?,'Open',?)",
                            (ident, end, end, json.dumps(item)),
                        )
                        db.execute(
                            "INSERT INTO changes VALUES(?,?,'Open')", (end, ident)
                        )
                    else:
                        db.execute(
                            "UPDATE incidents SET last=?,data=? WHERE id=?",
                            (end, json.dumps(item), ident),
                        )
                from operations import enqueue

                enqueue(db, self.channels, self.workspace, end, new_high)
                db.execute(
                    "DELETE FROM outbox WHERE due<? AND status NOT IN ('pending','sending')",
                    (end - 7 * 86400,),
                )
                db.execute(
                    "DELETE FROM runs WHERE t NOT IN (SELECT t FROM runs ORDER BY t DESC LIMIT 120)"
                )
                db.execute("DELETE FROM runs WHERE t<?", (end - 30 * 86400,))
                db.execute("DELETE FROM models WHERE t<?", (end - 7 * 86400,))
                db.execute("DELETE FROM changes WHERE t<?", (end - 30 * 86400,))
                db.execute(
                    "DELETE FROM incidents WHERE last<? AND state='Resolved'",
                    (end - 30 * 86400,),
                )
            self.problem = None
            self.last_success = end
            return True
        except Exception as exc:
            try:
                with closing(self.connect()) as db, db:
                    db.execute(
                        "INSERT OR REPLACE INTO config VALUES('failed_scan',?)", (end,)
                    )
            except sqlite3.Error:
                pass
            self.problem = (
                "Source unavailable. Check the read-only connection and table access."
                if not isinstance(exc, sqlite3.Error)
                else "Local history unavailable. Check disk access."
            )
            return False
        finally:
            self.lock.release()

    def change(self, ident, state):
        if state not in ("Open", "Acknowledged", "Resolved"):
            return False
        with closing(self.connect()) as db, db:
            if not db.execute(
                "UPDATE incidents SET state=? WHERE id=? AND state<>?",
                (state, ident, state),
            ).rowcount:
                return False
            db.execute(
                "INSERT INTO changes VALUES(?,?,?)", (int(time.time()), ident, state)
            )
            return True

    def snapshot(self):
        with closing(self.connect()) as db:
            db.execute("BEGIN")
            inventory = [
                dict(route=r, first=f, last=l, peak=p)
                for r, f, l, p in db.execute(
                    "SELECT route,first,last,peak FROM inventory ORDER BY last DESC,peak DESC,route"
                )
            ]
            daily = [
                dict(
                    day=day,
                    scans=scans,
                    peak=n,
                    peakErrors=e,
                    partial=partial,
                    peakChecked=checked,
                    routes=routes,
                    high=high,
                    signals=signals,
                )
                for day, scans, n, e, partial, checked, routes, high, signals in db.execute(
                    """
              SELECT day,count(*),max(requests),max(errors),sum(partial),max(checked),
              (SELECT count(*) FROM daily_keys k WHERE k.day=s.day AND category='route'),
              (SELECT count(*) FROM daily_keys k WHERE k.day=s.day AND category='High'),
              (SELECT count(*) FROM daily_keys k WHERE k.day=s.day AND category!='route')
              FROM daily_scans s GROUP BY day ORDER BY day DESC LIMIT 30
            """
                )
            ]
            gaps = db.execute(
                "SELECT count(*),coalesce(max(seconds),0),coalesce(sum(max(0,seconds-?)),0) FROM scan_gaps",
                (WINDOW,),
            ).fetchone()
            delivery = [
                dict(channel=c, state=s, count=n)
                for c, s, n in db.execute(
                    "SELECT channel,status,count(*) FROM outbox GROUP BY channel,status"
                )
            ]
            models = [
                dict(at=t, name=n, summary=m)
                for t, n, m in db.execute(
                    "SELECT t,name,summary FROM models ORDER BY t DESC LIMIT 2"
                )
            ]
            latest = db.execute(
                "SELECT data FROM runs ORDER BY t DESC LIMIT 1"
            ).fetchone()
            history = [
                dict(end=t, count=n, errors=e, flags=f)
                for t, n, e, f in db.execute(
                    """SELECT t,json_extract(data,'$.count'),json_extract(data,'$.errors'),
                   json_array_length(data,'$.findings') FROM runs ORDER BY t DESC LIMIT 120"""
                )
            ]
            incidents = [
                dict(json.loads(data), first=a, last=b, state=s)
                for a, b, s, data in db.execute(
                    """SELECT first,last,state,data FROM incidents ORDER BY state='Resolved',state='Acknowledged',
                   json_extract(data,'$.level')='Medium',last DESC LIMIT 500"""
                )
            ]
            stats = db.execute(
                """SELECT count(*),sum(state!='Resolved'),sum(state!='Resolved' AND json_extract(data,'$.level')='High') FROM incidents"""
            ).fetchone()
            total = db.execute("SELECT count(*) FROM incidents").fetchone()[0]
            changes = [
                dict(t=t, id=i, state=s)
                for t, i, s in db.execute(
                    "SELECT t,id,state FROM changes ORDER BY rowid DESC LIMIT 100"
                )
            ]
        return dict(
            daily=daily,
            inventory=inventory,
            delivery=delivery,
            interruptions=dict(count=gaps[0], longest=gaps[1], uncovered=gaps[2]),
            models=models,
            channels=list(self.channels),
            current=json.loads(latest[0]) if latest else None,
            history=history,
            incidents=incidents,
            changes=changes,
            total=total,
            unresolved=stats[1] or 0,
            urgent=stats[2] or 0,
            problem=self.problem,
            attempt=self.last_attempt,
        )
