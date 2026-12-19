"""Background analysis and transactional notification delivery for APISentry."""

import hashlib
import hmac
import http.client
import json
import math
import smtplib
import ssl
import threading
import time
from contextlib import closing
from datetime import datetime, timezone
from email.message import EmailMessage
from urllib.parse import urlsplit, urlencode


def endpoint(url):
    target = urlsplit(url)
    if (
        target.scheme != "https"
        or not target.hostname
        or target.username is not None
        or target.fragment
    ):
        raise ValueError(
            "Only HTTPS destinations without embedded credentials are supported."
        )
    return target


def send_http(url, method, headers, payload=None):
    target = endpoint(url)
    path = target.path or "/"
    if target.query:
        path += "?" + target.query
    with closing(
        http.client.HTTPSConnection(
            target.hostname,
            target.port or 443,
            timeout=20,
            context=ssl.create_default_context(),
        )
    ) as client:
        client.request(method, path, body=payload, headers=headers)
        response = client.getresponse()
        if not 200 <= response.status < 300:
            error = ValueError("Upstream request not accepted")
            error.upstream_status = response.status
            raise error
        if method == "GET" or "X-API-Key" in headers:
            raw = response.read(2_000_001)
            if len(raw) > 2_000_000:
                raise ValueError("Model response exceeds budget")
            return json.loads(raw)


class UncertainDelivery(Exception):
    """An SMTP disconnect after handoff has no safe automatic replay."""


def deliver(channel, settings, report):
    body = json.dumps(report, sort_keys=True, separators=(",", ":")).encode()
    if channel == "webhook":
        mac = hmac.new(
            settings["signing_key"].encode(), body, hashlib.sha256
        ).hexdigest()
        send_http(
            settings["url"],
            "POST",
            {
                "Content-Type": "application/json",
                "X-APISentry-Signature": "sha256=" + mac,
                "Idempotency-Key": report["event"],
            },
            body,
        )
    elif channel == "email":
        message = EmailMessage()
        message["From"] = settings["sender"]
        message["To"] = settings["recipient"]
        message["Subject"] = (
            "APISentry | " + report["workspace"] + " | High priority review"
        )
        message["Message-ID"] = "<" + report["event"] + "@apisentry.invalid>"
        message.set_content(
            "New high priority incidents: "
            + str(report["count"])
            + "\nReview in Studio.\nEvent: "
            + report["event"]
        )
        started = False
        try:
            with smtplib.SMTP_SSL(
                settings["host"],
                int(settings.get("port", 465)),
                timeout=12,
                context=ssl.create_default_context(),
            ) as client:
                client.login(settings["user"], settings["password"])
                started = True
                client.send_message(message)
        except (
            smtplib.SMTPDataError,
            smtplib.SMTPRecipientsRefused,
            smtplib.SMTPSenderRefused,
        ):
            raise
        except Exception:
            if started:
                raise UncertainDelivery() from None
            raise
    else:
        raise ValueError("Channel disabled")


def enqueue(db, channels, workspace, timestamp, kinds):
    if not kinds:
        return
    event = hashlib.sha256(
        f"{workspace}:{timestamp}:{sorted(kinds)}".encode()
    ).hexdigest()
    summary = dict(
        event=event,
        workspace=workspace,
        at=timestamp,
        count=len(kinds),
        rules=sorted(set(kinds)),
    )
    for channel in channels:
        db.execute(
            "INSERT OR IGNORE INTO outbox(event,channel,body,due) VALUES(?,?,?,?)",
            (event, channel, json.dumps(summary), timestamp),
        )


def dispatch(engine, settings, now, sender=deliver):
    # Single worker per tenant. Leases recover interrupted sends after restart.
    for _ in range(8):
        with closing(engine.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            # A crashed SMTP send may already have been accepted. Avoid blind replay.
            db.execute(
                "UPDATE outbox SET status='uncertain' WHERE status='sending' AND channel='email' AND due<=?",
                (now,),
            )
            db.execute(
                "UPDATE outbox SET status=CASE WHEN attempts>=4 THEN 'failed' ELSE 'pending' END,attempts=attempts+1 WHERE status='sending' AND channel='webhook' AND due<=?",
                (now,),
            )
            row = db.execute(
                "SELECT event,channel,body,attempts FROM outbox WHERE status='pending' AND due<=? ORDER BY due LIMIT 1",
                (now,),
            ).fetchone()
            if not row:
                return
            event, channel, body, attempts = row
            db.execute(
                "UPDATE outbox SET status='sending', due=? WHERE event=? AND channel=?",
                (now + 120, event, channel),
            )
        try:
            if channel not in settings:
                status = "disabled"
            else:
                sender(channel, settings[channel], json.loads(body))
                status = "sent"
        except UncertainDelivery:
            status = "uncertain"
        except Exception:
            status = "failed" if attempts >= 4 else "pending"
        with closing(engine.connect()) as db, db:
            db.execute(
                "UPDATE outbox SET status=?,attempts=attempts+1,due=? WHERE event=? AND channel=? AND status='sending' AND due=?",
                (status, now + 60 * 2**attempts, event, channel, now + 120),
            )


def number(n):
    if type(n) is not int or n < 0:
        raise ValueError("Unexpected model output")
    return n


def inference(engine, config, now, call=send_http):
    if not config:
        return
    with closing(engine.connect()) as db:
        completed = dict(db.execute("SELECT name,max(t) FROM models GROUP BY name"))
    snapshot = engine.snapshot()["current"]
    if not snapshot or engine.problem or now - snapshot["end"] > 135:
        return
    end = snapshot["end"]

    def iso(t):
        return datetime.fromtimestamp(t, timezone.utc).isoformat()

    headers = {"X-API-Key": config["api_key"], "Content-Type": "application/json"}
    base = config["origin"].rstrip("/") + "/api/v1/security/"
    params = urlencode(
        dict(
            baseline_start=iso(end - 87300),
            baseline_end=iso(end - 901),
            target_start=iso(end - 900),
            target_end=iso(end),
        )
    )
    rows = snapshot["series"]

    def trend():
        r = call(base + "traffic-trends/analyze?" + params, "GET", headers)
        predictions = r["predictions"]
        if not isinstance(predictions, list) or any(
            type(x["is_anomaly"]) is not bool for x in predictions
        ):
            raise ValueError()
        if not predictions:
            return "No baseline or target data"
        return f"{sum(p['is_anomaly'] for p in predictions)} flagged intervals of {len(predictions)}"

    def cluster():
        if snapshot["truncated"] or snapshot["invalid"]:
            return "Incomplete traffic window"
        if len(set(map(tuple, rows))) < 3:
            return "Insufficient variation"
        # Only minute-level volumes and server-error counts leave this process.
        result = call(
            base + "clustering/analyze",
            "POST",
            headers,
            json.dumps(
                dict(feature_vectors=rows, contamination=0.1, random_state=42)
            ).encode(),
        )
        n = number(result["kmeans"]["anomaly_count"])
        if n > len(rows):
            raise ValueError()
        return f"{n} outlier minutes of {len(rows)}"

    for name, operation in [("Traffic trend", trend), ("Clustering", cluster)]:
        if name in completed and now - completed[name] < 900:
            continue
        try:
            summary = operation() if snapshot["count"] else "No traffic"
        except Exception:
            summary = "Unavailable · check model and access"
        with closing(engine.connect()) as db, db:
            db.execute(
                "INSERT OR REPLACE INTO models VALUES(?,?,?)", (now, name, summary)
            )
            db.execute("DELETE FROM models WHERE t<?", (now - 7 * 86400,))


def background(engine, settings, stop):
    def loop(fn):
        while not stop.is_set():
            try:
                fn()
            except Exception:
                # No upstream details, tokens or endpoint URLs in logs.
                print(
                    "Background job failed. Check configuration and local storage.",
                    flush=True,
                )
            stop.wait(15)

    def run_alerts():
        dispatch(engine, settings.get("alerts", {}), int(time.time()))

    def run_models():
        inference(engine, settings.get("models"), int(time.time()))

    for job in (run_alerts, run_models):
        threading.Thread(target=loop, args=(job,), daemon=True).start()
