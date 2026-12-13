"""Narrow adapter for the project's ten existing analyst operations."""

from datetime import datetime, timezone, timedelta
import json, math, threading, time
from urllib.parse import urlencode
from fastapi import HTTPException
from operations import send_http

ROUTES = {
    "bola": "bola/window",
    "login": "bruteforce/window",
    "rate": "rate-anomaly/window",
    "risk": "behavior/window",
    "bot": "bot/analyze",
    "trend": "traffic-trends/analyze",
    "advice": "mitigation/analyze",
    "cluster": "clustering/analyze",
    "token": "token-classifier/predict",
    "payload": "payload-classifier/predict",
}
SAMPLES = {"cluster", "token", "payload"}


def numeric(value):
    return type(value) in (float, int) and math.isfinite(value) and abs(value) <= 1e15


def samples(check, data):
    if not isinstance(data, dict):
        raise ValueError()
    if check == "cluster":
        v = data.get("feature_vectors")
        if not (
            isinstance(v, list)
            and 3 <= len(v) <= 500
            and all(
                isinstance(row, list)
                and 1 <= len(row) <= 128
                and len(row) == len(v[0])
                and all(map(numeric, row))
                for row in v
            )
        ):
            raise ValueError()
        return {"feature_vectors": v, "contamination": 0.1, "random_state": 42}
    if check == "token":
        f = data.get("features")
        if not (
            isinstance(f, dict)
            and 1 <= len(f) <= 256
            and all(0 < len(k) <= 128 and numeric(v) for k, v in f.items())
        ):
            raise ValueError()
        return {"features": f}
    p = data.get("payloads")
    if not (
        isinstance(p, list)
        and 1 <= len(p) <= 20
        and all(isinstance(x, str) and x.strip() and len(x) <= 1024 for x in p)
    ):
        raise ValueError()
    return {"payloads": p}


def prepare(check, body, now):
    path = "/api/v1/security/" + ROUTES[check]
    if check in SAMPLES:
        return path, "POST", json.dumps(samples(check, body), allow_nan=False).encode()
    if not isinstance(body, dict):
        raise ValueError()
    minutes = body.get("minutes")
    end = body.get("end")
    if (
        type(minutes) != int
        or minutes not in (15, 60, 360, 1440)
        or type(end) != int
        or abs(end - now * 1000) > 600000
    ):
        raise ValueError()

    def iso(t):
        return datetime.fromtimestamp(t / 1000, timezone.utc).isoformat()

    start = end - minutes * 60000
    params = dict(start_time=iso(start), end_time=iso(end - 1), page=1, page_size=500)
    if check in {"bola","login","rate","risk"}:
        params = dict(end_time=iso(end), minutes=minutes)
    if check in {"bot","advice"}: params["max_records"]=5000
    if check == "trend":
        params = dict(
            baseline_start=iso(start - 86400000),
            baseline_end=iso(start - 1),
            target_start=iso(start),
            target_end=iso(end - 1),
        )
    return path + "?" + urlencode(params), "GET", None


class Gateway:
    def __init__(self, settings):
        self.settings = settings
        self.slots = threading.BoundedSemaphore(2)
        self.lock = threading.Lock()
        self.last = {}

    def run(self, check, raw):
        if not self.settings or check not in ROUTES:
            raise HTTPException(404)
        if len(raw) > 262144:
            raise HTTPException(413)
        try:
            path, method, body = prepare(check, json.loads(raw), time.time())
        except (ValueError, TypeError, OverflowError, RecursionError):
            raise HTTPException(422, "Invalid review input") from None
        if not self.slots.acquire(blocking=False):
            raise HTTPException(429)
        try:
            with self.lock:
                now = time.monotonic()
                if now - self.last.get(check, -1000) < 5:
                    raise HTTPException(429)
                self.last[check] = now
            headers = {
                "X-API-Key": self.settings["api_key"],
                "Content-Type": "application/json",
            }
            data = send_http(
                self.settings["origin"].rstrip("/") + path, method, headers, body
            )
            if not isinstance(data, dict):
                raise ValueError()
            # Only fields used by the UI. Never forward arbitrary server error text or raw samples.
            keys = {
                "analyzed_event_count",
                "missing_actor_count","window_count",
                "total_events_analyzed",
                "verdict",
                "confidence",
                "predicted_label",
                "target_window_count",
                "baseline_window_count",
                "anomaly_count",
            }
            safe = {
                k: data[k]
                for k in keys.intersection(data)
                if type(data[k]) in (int, float, str)
            }

            def subset(obj, fields):
                if not isinstance(obj, dict):
                    raise ValueError()
                return {
                    k: v
                    for k, v in obj.items()
                    if k in fields and type(v) in (str, float, int, bool)
                }

            for field in ("results", "evidences", "predictions"):
                if field in data:
                    if not isinstance(data[field], list):
                        raise ValueError()
                    safe[field] = [
                        subset(
                            item,
                            {
                                "risk_level",
                                "risk_score",
                                "classification",
                                "label",
                                "low_margin",
                                "window_start",
                                "is_anomaly",
                                "distinct_object_count",
                                "failed_attempt_count",
                                "failure_count",
                                "request_count",
                                "resource_type",
                            },
                        )
                        for item in data[field]
                    ]
            if "kmeans" in data:
                safe["kmeans"] = subset(data["kmeans"], {"anomaly_count"})
            if check == "bot":
                safe["summary"] = subset(
                    data["summary"],
                    {
                        "suspicious_automation_candidates",
                        "unknown_clients",
                        "malformed_records_skipped",
                    },
                )
                safe["limits"] = subset(data.get("limits", {}), {"truncated"})
            if check == "advice":
                detection = data["detection"]
                safe["detection"] = {
                    "total_events_analyzed": detection["total_events_analyzed"],
                    "limits": subset(detection.get("limits", {}), {"truncated"}),
                }
                safe["mitigation"] = {
                    "outcomes": [
                        dict(
                            status=r.get("status"),
                            decision=subset(r.get("decision") or {}, {"decision"}),
                        )
                        for r in data["mitigation"]["outcomes"]
                    ]
                }
            json.dumps(safe, allow_nan=False)
            return safe
        except HTTPException:
            raise
        except Exception as exc:
            code = getattr(exc, "upstream_status", 502)
            raise HTTPException(
                code if code in (404, 422, 429, 503) else 502, "Analysis unavailable"
            ) from None
        finally:
            self.slots.release()
