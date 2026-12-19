"""Opt-in push policy for a trusted webhook receiver. No listener or live transport."""
import hashlib
import hmac
import json
import re
import sqlite3
from contextlib import closing

NOTICE = "Open APISentry to review an incident."


class PushAdapter:
    """Bindings use opaque provider references. Never pass raw registration tokens."""

    def __init__(self, path, secrets, provider):
        if not secrets or any(not isinstance(k, str) or len(k) < 32 for k in secrets.values()):
            raise ValueError("Separate signing keys required")
        if len(set(secrets.values())) != len(secrets) or not callable(provider):
            raise ValueError("Invalid push provider or reused secret")
        self.path, self.secrets, self.provider = path, dict(secrets), provider
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS bindings(
                    device TEXT PRIMARY KEY, workspace TEXT NOT NULL, since INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS receipts(
                    workspace TEXT, event TEXT, device TEXT, at INTEGER, state TEXT,
                    PRIMARY KEY(workspace,event,device)
                );
            """)

    def consent(self, workspace, device, enabled, now):
        if workspace not in self.secrets or not re.fullmatch("[0-9a-f]{32}", device):
            raise ValueError("Unknown binding")
        if type(enabled) is not bool or type(now) is not int:
            raise ValueError("Explicit consent and server time required")
        with closing(sqlite3.connect(self.path)) as db, db:
            if enabled:
                db.execute("INSERT OR IGNORE INTO bindings VALUES (?,?,?)",(device,workspace,now))
                if db.execute("SELECT workspace FROM bindings WHERE device=?", (device,)).fetchone()[0] != workspace:
                    raise ValueError("Revoke prior binding first")
            else:
                db.execute("DELETE FROM bindings WHERE device=? AND workspace=?",(device,workspace))

    def receive(self, workspace, body, headers, now):
        if workspace not in self.secrets or len(body)>16384 or type(now) is not int:
            raise ValueError("Invalid push request")
        signature = "sha256=" + hmac.new(self.secrets[workspace].encode(), body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, headers.get("X-APISentry-Signature","")):
            raise ValueError("Unverified sender")
        payload = json.loads(body)
        event = payload.get("event","")
        issued = payload.get("at")
        if (payload.get("workspace") != workspace or not re.fullmatch("[0-9a-f]{64}",event)
                or event != headers.get("Idempotency-Key") or type(issued) is not int
                or not 0 <= now-issued <= 1800):
            raise ValueError("Invalid workspace, event or time")
        outcomes = []
        with closing(sqlite3.connect(self.path)) as db:
            with db:
                db.execute("DELETE FROM receipts WHERE at<?", (now-86400,))
            devices=db.execute("SELECT device FROM bindings WHERE workspace=? AND since<?",
                               (workspace,issued)).fetchall()
            for (device,) in devices:
                with db:
                    claimed=db.execute("""INSERT OR IGNORE INTO receipts
                        SELECT workspace,?,device,?,'uncertain' FROM bindings
                        WHERE device=? AND workspace=? AND since<?""",
                        (event,now,device,workspace,issued)).rowcount
                if not claimed:
                    continue
                # Reserve before handoff. Never replay a potentially delivered event.
                try:
                    outcome=self.provider(device, NOTICE, event)
                except Exception:
                    outcome="uncertain"
                if outcome not in ("accepted","invalid"):
                    outcome="uncertain"
                with db:
                    if outcome=="invalid":
                        db.execute("DELETE FROM bindings WHERE device=? AND workspace=? AND since<?",
                                   (device,workspace,issued))
                    db.execute("UPDATE receipts SET state=? WHERE workspace=? AND event=? AND device=?",
                               (outcome,workspace,event,device))
                outcomes.append(outcome)
        return outcomes
