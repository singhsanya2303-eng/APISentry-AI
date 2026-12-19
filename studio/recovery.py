"""Offline local history snapshots. No credentials or upstream DB are copied."""

import hashlib
import json
import os
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import time


def source_id(workspace):
    if workspace.get("simulation"):
        return b"simulation"
    from psycopg.conninfo import conninfo_to_dict

    db = conninfo_to_dict(workspace["dsn"])
    return hashlib.sha256(
        json.dumps([db.get(k) for k in ("host", "port", "dbname")]).encode()
    ).digest()


def local_file(folder, name, workspace):
    mode = "Simulation" if workspace.get("simulation") else "PostgreSQL"
    return folder / f"{mode}-{name}.sqlite3"


def checked_copy(source, target, name, workspace, restore=False):
    if target.parent.is_symlink() or source.parent.is_symlink():
        raise ValueError("Use dedicated storage")
    if any(
        Path(str(target) + suffix).exists() or Path(str(target) + suffix).is_symlink()
        for suffix in ("-wal", "-shm", "-journal")
    ):
        raise FileExistsError("Destination sidecar present")
    if target.exists() or target.is_symlink():
        raise FileExistsError("Destination already exists")
    if not source.is_file() or source.is_symlink():
        raise ValueError("No usable history")
    expected = source_id(workspace)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, filename = tempfile.mkstemp(dir=target.parent, suffix=".new")
    os.close(fd)
    temp = Path(filename)
    try:
        with closing(
            sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)
        ) as src, closing(sqlite3.connect(temp)) as db:
            src.backup(db)
            db.execute("PRAGMA trusted_schema=OFF")
            if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise ValueError("Damaged history")
            for table in ("config", "incidents", "changes", "runs", "models", "outbox"):
                if not db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                    (table,),
                ).fetchone():
                    raise ValueError("Incomplete history")
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='trigger'"
            ).fetchone():
                raise ValueError("Unexpected history schema")
            config = dict(db.execute("SELECT k,v FROM config"))
            if config.get("workspace") != name or (
                not restore and "backup_workspace" in config
            ):
                raise ValueError("History workspace mismatch")
            if config.get("source", b"simulation") != expected:
                raise ValueError("Source mismatch")
            if restore and config.get("backup_workspace") != name:
                raise ValueError("Workspace mismatch")
            with db:
                from monitor import protect_history

                protect_history(db)
                db.execute(
                    "INSERT OR IGNORE INTO config VALUES('workspace',?)", (name,)
                )
                if restore:
                    db.execute("DELETE FROM config WHERE k='backup_workspace'")
                else:
                    db.execute(
                        "INSERT OR REPLACE INTO config VALUES('backup_workspace',?)",
                        (name,),
                    )
                db.execute("DELETE FROM outbox WHERE status IN ('pending','sending')")
                db.execute(
                    "UPDATE outbox SET body='{}' WHERE status NOT IN ('pending','sending')"
                )
            db.execute("VACUUM")
        # Hard link publishes the complete file without replacing an existing DB.
        os.link(temp, target)
    finally:
        temp.unlink(missing_ok=True)


def administer(name, workspace, restore):
    history = local_file(Path(os.getenv("STUDIO_DATA", "data")), name, workspace)
    folder = Path("backups") / name
    if not restore:
        destination = folder / (time.strftime("%Y%m%d-%H%M%S") + "-" + history.name)
        checked_copy(history, destination, name, workspace)
        print("Snapshot saved:", destination)
        return
    if history.exists() or any(
        Path(str(history) + suffix).exists() for suffix in ("-wal", "-shm", "-journal")
    ):
        print(
            "Stopped. An existing database or journal is present. Preserve it and restore only to an empty location."
        )
        return
    options = sorted(folder.glob("*-" + history.name), reverse=True)
    if not options:
        print("No matching snapshot found.")
        return
    for i, p in enumerate(options, 1):
        print(i, p.name)
    selection = input("Snapshot number (Enter cancels): ").strip()
    if not selection or not 1 <= int(selection) <= len(options):
        return
    checked_copy(options[int(selection) - 1], history, name, workspace, True)
    print("History restored. Pending notifications were excluded. Restart the gateway.")
