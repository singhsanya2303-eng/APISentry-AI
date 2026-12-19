"""Small, offline, disposable staging drill. Never accepts an external archive."""
from contextlib import closing
import io
import os
from pathlib import Path
import shutil
import sqlite3
import tarfile
import time
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from operations import enqueue

LIMIT = 256 * 1024**2
CONTEXT = b"APISentry synthetic restore v1"


def unpack(blob, cipher, target, free=None):
    if target.exists():
        raise FileExistsError("Refusing to overwrite an existing restore")
    available = shutil.disk_usage(target.parent).free if free is None else free
    if available < 2 * len(blob):
        raise OSError("Insufficient recovery space")
    data = cipher.decrypt(blob[:12], blob[12:], CONTEXT)
    target.mkdir(mode=0o700)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        archive.extractall(target, filter="data")


def recover(cluster, home):
    # Both the collector and service have exited. PostgreSQL is stopped.
    started = time.monotonic()
    source = home / "history/PostgreSQL-alpha.sqlite3"
    with closing(sqlite3.connect(source)) as db, db:
        enqueue(db, ["email", "webhook"], "alpha", int(time.time()), ["Server errors"])
        db.execute("UPDATE outbox SET status='sending' WHERE channel='webhook'")
    folders = {"cluster": cluster, "history":home/"history", "collector":home/".apisentry-studio"}
    files = [p for d in folders.values() for p in d.rglob("*")]
    if any(p.is_symlink() for p in files) or sum(p.stat().st_size for p in files) > LIMIT:
        raise RuntimeError("Requires a small isolated fixture without linked files")
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        for name, path in folders.items():
            archive.add(path, arcname=name)
    key = AESGCM.generate_key(bit_length=256)
    cipher = AESGCM(key)
    nonce = os.urandom(12)
    snapshot = home / "trial.enc"
    with snapshot.open("xb") as output:
        output.write(nonce + cipher.encrypt(nonce, stream.getvalue(), CONTEXT))
    snapshot.chmod(0o600)
    blob = snapshot.read_bytes()
    target = cluster.parent / "clean"
    for candidate, decoder, free, expected in (
        (blob, cipher, 0, OSError),
        (blob[:-1]+bytes([blob[-1]^1]), cipher, None, InvalidTag),
        (blob, AESGCM(AESGCM.generate_key(bit_length=256)), None, InvalidTag),
    ):
        try:
            unpack(candidate, decoder, target, free)
        except expected:
            assert not target.exists()
        else:
            raise AssertionError("Unsafe restore accepted")
    unpack(blob, cipher, target)
    try:
        unpack(blob, cipher, target)
    except FileExistsError:
        pass
    else:
        raise AssertionError("Overwrite allowed")
    for entry in target.rglob("*"):
        entry.chmod(0o700 if entry.is_dir() else 0o600)
    # Validate every restored SQLite store and withhold uncertain deliveries.
    for dbfile in list((target/"history").glob("*.sqlite3")) + list((target/"collector").glob("*.sqlite3")):
        with closing(sqlite3.connect(dbfile)) as db:
            assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    with closing(sqlite3.connect(target/"history/PostgreSQL-alpha.sqlite3")) as db, db:
        states = dict(db.execute("SELECT channel,status FROM outbox"))
        assert states == {"email":"pending", "webhook":"sending"}
        db.execute("UPDATE outbox SET status='uncertain',body='{}' WHERE status IN ('sending','pending')")
        assert db.execute("SELECT count(*) FROM outbox WHERE status='uncertain'").fetchone()[0] == 2
    (target/"collector").rename(target/".apisentry-studio")
    print("RESTORE PASS fresh cluster, history, collector, wrong key, tamper, simulated low space, overwrite, two alerts held",
          "archive_bytes", len(blob), "copy_seconds", round(time.monotonic()-started,3),flush=True)
    return target
