"""Validate one isolated observation stream. Never splice or resume logs."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from pilot_report import evaluate


def inspect(path, now=None):
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 2097152:
            raise ValueError
        rows = [json.loads(line) for line in path.read_text(encoding="utf8").splitlines()]
        result = evaluate(rows)
        if result["status"] in ("24h", "short"):
            result = evaluate(rows, require_binding=True)
            state = "PASS" if result["status"] == "24h" else "SHORT_ONLY"
        else:
            age = (time.time() if now is None else now) - rows[-1]["end"]
            if any(r["expected_errors"] != r["errors"] for r in rows):
                raise ValueError
            state = "STALE" if age >= 120 else "CLOCK_ERROR" if age < -5 else "RECENT"
        return dict(state=state, samples=result["samples"], required=1441,
                    span=result["observation_span"], restore_ms=result["restore_ms"])
    except (ValueError, KeyError, TypeError, OSError, OverflowError, AttributeError,
            IndexError, RecursionError):
        return {"state":"INVALID_OR_MISSING"}


def run(path):
    if path.exists() or path.is_symlink():
        raise FileExistsError("Choose a fresh log file")
    reset = None
    if os.name == "nt":
        import ctypes
        reset = ctypes.windll.kernel32.SetThreadExecutionState
        if not reset(0x80000001):
            raise RuntimeError("Could not request Windows idle sleep prevention")
    try:
        command = [sys.executable, str(Path(__file__).with_name("pilot.py")),
                   "--day", "--output", str(path)]
        with subprocess.Popen(command) as proc:
            try:
                while proc.poll() is None:
                    try:
                        proc.wait(timeout=65)
                    except subprocess.TimeoutExpired:
                        print(json.dumps(inspect(path)), flush=True)
            finally:
                if proc.poll() is None:
                    proc.terminate()
        if proc.returncode:
            raise SystemExit(proc.returncode)
    finally:
        if reset:
            reset(0x80000000)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("log", type=Path)
    parser.add_argument("--start", action="store_true")
    args = parser.parse_args()
    if args.start:
        run(args.log)
    report = inspect(args.log)
    print(json.dumps(report))
    raise SystemExit(0 if report["state"] == "PASS" else 2)
