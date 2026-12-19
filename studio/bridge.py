"""Same-host SDK spool to a dedicated, migrated PostgreSQL database."""

from contextlib import closing
from datetime import datetime, timezone
import sqlite3
import time
import psycopg
from studio_capture import location
from monitor import postgres, signed_decision


class Bridge:
    def __init__(self, project, name, fingerprint, dsn):
        self.path = location(project)
        self.binding = name + ":" + fingerprint.hex()
        self.dsn = dsn
        self.health = {"state": "Waiting"}

    def pending(self):
        if not self.path.is_file() or self.path.is_symlink():
            raise FileNotFoundError
        with closing(
            sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True)
        ) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "CREATE TABLE IF NOT EXISTS sdk_target(id INTEGER PRIMARY KEY, target TEXT)"
            )
            db.execute("INSERT OR IGNORE INTO sdk_target VALUES(1,?)", (self.binding,))
            if (
                db.execute("SELECT target FROM sdk_target WHERE id=1").fetchone()[0]
                != self.binding
            ):
                raise PermissionError
            self.sdk_key = db.execute(
                "SELECT salt FROM local_config WHERE id=1"
            ).fetchone()[0]
            cols = {r[1] for r in db.execute("PRAGMA table_info(events)")}
            if "delivery_id" not in cols:
                db.execute("ALTER TABLE events ADD COLUMN delivery_id TEXT")
                db.execute("ALTER TABLE events ADD COLUMN sent INTEGER DEFAULT 0")
                db.execute("CREATE INDEX sdk_queue ON events(sent,t)")
            db.execute(
                "CREATE INDEX IF NOT EXISTS sdk_delivery ON events(delivery_id) WHERE sent=0"
            )
            db.execute("""CREATE TRIGGER IF NOT EXISTS sdk_unsent_loss
                AFTER DELETE ON events WHEN OLD.sent=0
                BEGIN UPDATE stats SET lost=lost+1 WHERE id=1; END""")
            db.execute(
                "UPDATE events SET delivery_id=lower(hex(randomblob(16))) WHERE delivery_id IS NULL AND rowid IN (SELECT rowid FROM events WHERE sent=0 ORDER BY t LIMIT 1000)"
            )
            rows = db.execute(
                "SELECT delivery_id,t,method,path,client,status,ms,actor,policy FROM events WHERE sent=0 ORDER BY t LIMIT 1000"
            ).fetchall()
            total = db.execute("SELECT count(*) FROM events WHERE sent=0").fetchone()[0]
            lost = db.execute("SELECT lost FROM stats WHERE id=1").fetchone()[0]
            latest = db.execute("SELECT max(t) FROM events").fetchone()[0]
        return rows, total, lost, latest

    def deliver(self, rows):
        records = []
        for uid, t, verb, path, peer, status, ms, actor, policy in rows:
            key = "sdk-" + uid
            stamp = datetime.fromtimestamp(t, timezone.utc)
            event = (
                stamp.timestamp(),
                verb[:10],
                path[:500],
                peer or "unknown",
                status,
                ms,
                actor,
            )
            records.append(
                (
                    key,
                    stamp,
                    *event[1:],
                    signed_decision(self.sdk_key, key, event, policy),
                    key,
                )
            )
        with psycopg.connect(self.dsn, connect_timeout=5) as db:
            db.execute("SET LOCAL statement_timeout='8s'")
            db.execute("SELECT pg_advisory_xact_lock(765492031)")
            with db.cursor() as cur:
                cur.executemany(
                    """INSERT INTO public.api_traffic_logs
                (request_id,timestamp,method,path,client_ip,status_code,response_time_ms,actor_id,user_agent,query_params)
                SELECT %s,%s,%s,%s,%s,%s,%s,%s,%s,'{}'::json
                WHERE NOT EXISTS (SELECT 1 FROM public.api_traffic_logs WHERE request_id=%s)""",
                    records,
                )
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executemany(
                "UPDATE events SET sent=1 WHERE sent=0 AND delivery_id=?",
                [(r[0],) for r in rows],
            )

    def __call__(self, end):
        self.health = {"state": "Retrying"}
        # Drain a bounded backlog without holding the SQLite writer lock over I/O.
        deadline = time.monotonic() + 8
        imported = 0
        for _ in range(8):
            try:
                rows, total, lost, latest = self.pending()
            except FileNotFoundError:
                self.health = {"state": "Missing"}
                raise
            except PermissionError:
                self.health = {"state": "Mismatch"}
                raise
            self.health.update(pending=total, lost=lost, latest=latest)
            if rows:
                self.deliver(rows)
                imported += len(rows)
            self.health.update(pending=total - len(rows), acknowledged=imported)
            if total <= len(rows) or time.monotonic() >= deadline:
                break
        result = postgres(end, self.dsn, sdk_key=self.sdk_key)
        self.health.update(
            state="Backlog" if self.health["pending"] else "Connected", sync=time.time()
        )
        return result
