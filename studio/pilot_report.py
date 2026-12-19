"""Validate aggregate pilot evidence without reading any workspace or credentials."""

import argparse, json, math, hashlib
from pathlib import Path
from datetime import datetime, timezone


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def pilot_digest():
    h = hashlib.sha256()
    for name in ("pilot.py", "pilot_report.py", "monitor.py", "studio_capture.py", "studio.py", "bridge.py", "operations.py"):
        h.update(name.encode() + b"\0" + Path(__file__).with_name(name).read_bytes())
    return h.hexdigest()


def evaluate(rows, require_binding=False):
    require(bool(rows), "No observations")
    summary = rows[-1] if "mode" in rows[-1] else None
    samples = rows[:-1] if summary else rows
    require(0 < len(samples) <= 1441, "Invalid sample count")
    began = samples[0]["started"]
    if require_binding:
        require(summary is not None and summary.get("source_sha256") == pilot_digest(),
                "Missing or mismatched pilot source")
        require(all(row.get("expected_errors") == row["errors"] for row in samples),
                "Error count mismatch")
    previous = 0
    last_end = None
    for i, row in enumerate(samples):
        require(
            all(type(v) in (int, float) and math.isfinite(v) for v in row.values()),
            "Invalid measurement",
        )
        require(
            row["sample"] == i
            and row["started"] == began
            and row["app_total"] == 100 + i,
            "Missing or mixed observations",
        )
        require(
            row["end"] == row["utc_epoch"]
            and abs(row["end"] - began - row["elapsed"]) < 5,
            "Clock drift",
        )
        require(
            0 < row["gap"] < 120 and abs(row["elapsed"] - previous - row["gap"]) < 0.01,
            "Observation gap",
        )
        require(
            row["count"] == row["expected"] and row["count"] > 0 and row["lost"] == 0,
            "Capture mismatch",
        )
        require(
            0 <= row["errors"] <= row["count"] and row["flags"] >= 0,
            "Invalid event totals",
        )
        require(
            all(type(row[k]) is int for k in (
                "sample", "app_total", "count", "expected", "errors", "flags", "lost"
            ))
            and row["count"] <= row["app_total"]
            and (last_end is None or 0 < row["end"] - last_end < 120),
            "Invalid counters or clock regression",
        )
        last_end = row["end"]
        previous = row["elapsed"]
    first = samples[0]
    require(
        first["errors"] == 5 and first["flags"] >= 1 and first["count"] == 100,
        "Initial fixture mismatch",
    )
    if summary:
        require(
            summary["restored"] is True
            and type(summary["samples"]) is int
            and summary["samples"] == len(samples)
            and type(summary["restore_ms"]) in (int, float)
            and math.isfinite(summary["restore_ms"])
            and summary["restore_ms"] >= 0,
            "Restore missing",
        )
        require(
            (summary["mode"] == "24h" and len(samples) == 1441 and previous - first["elapsed"] >= 86400 and last_end - first["end"] >= 86400)
            or (summary["mode"] == "short" and len(samples) == 1),
            "Insufficient duration",
        )
    return dict(
        status=summary["mode"] if summary else "incomplete",
        start_utc=datetime.fromtimestamp(began, timezone.utc).isoformat(),
        samples=len(samples),
        elapsed_seconds=previous,
        observation_span=round(previous - first["elapsed"], 3),
        requests=samples[-1]["app_total"],
        max_gap_seconds=max(x["gap"] for x in samples),
        windows_with_flags=sum(x["flags"] > 0 for x in samples),
        restore_ms=summary["restore_ms"] if summary else None,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("log", type=Path)
    parser.add_argument("--bound", action="store_true")
    args = parser.parse_args()
    result = evaluate([json.loads(line) for line in args.log.read_text().splitlines()], require_binding=args.bound)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["status"] == "24h" else 2)
