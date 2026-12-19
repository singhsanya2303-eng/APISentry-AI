"""Offline decision aid. Never deploys or grants authorization."""
import argparse
import hashlib
import json
from pathlib import Path
from pilot_report import evaluate

REQUIRED = ("owner_key_recovery", "device_update", "physical_android", "external_staging",
            "hosted_ci", "docker_restore", "independent_privacy", "independent_labels",
            "tester_feedback", "support_and_rollback", "accepted_limits", "owner_signoff")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def assess(apk, source, pilot, review):
    files = {"apk":digest(apk), "source":digest(source)}
    blockers = []
    if review.get("hashes") != files:
        blockers.append("candidate_mismatch")
    if review.get("critical_issues") != []:
        blockers.append("critical_issues_unresolved_or_unknown")
    checks = review.get("evidence", {})
    if not isinstance(checks, dict):
        checks = {}
    required = list(REQUIRED)
    if review.get("background_push") is not False:
        required.append("native_push_delivery")
    for name in required:
        item = checks.get(name)
        if not (isinstance(item,dict) and item.get("passed") is True
                and isinstance(item.get("reference"),str) and item["reference"].strip()):
            blockers.append(name)
    try:
        rows = [json.loads(line) for line in pilot.read_text(encoding="utf8").splitlines()]
        result = evaluate(rows, require_binding=True)
        if result["status"] != "24h":
            blockers.append("full_pilot_required")
    except (ValueError, OSError, KeyError, TypeError, OverflowError, AttributeError):
        result = None
        blockers.append("missing_or_invalid_pilot")
    return dict(hashes=files, pilot=result, blockers=blockers,
                decision="HOLD" if blockers else "READY_FOR_HUMAN_REVIEW",
                deployment_authorized=False)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("apk","source","pilot","review"):
        p.add_argument(arg,type=Path)
    a=p.parse_args()
    result=assess(a.apk,a.source,a.pilot,json.loads(a.review.read_text(encoding="utf8")))
    print(json.dumps(result,indent=2))
    raise SystemExit(2 if result["blockers"] else 0)
