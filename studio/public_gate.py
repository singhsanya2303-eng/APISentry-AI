"""Offline release checklist. A passing result still requires a human decision."""
import argparse
import json
import re
from pathlib import Path

import beta_gate

PUBLIC = (
    "independent_security", "privacy_notice", "retention_and_deletion",
    "store_declarations", "signed_bundle_review", "support_contact",
    "rollback_rehearsal", "rollout_approval",
)
STAGES = (0, 1, 5, 20, 50, 100)


def required(review):
    keys = list(beta_gate.REQUIRED + PUBLIC)
    if review.get("background_push") is not False:
        keys.append("native_push_delivery")
    if review.get("remote_collectors") is not False:
        keys.extend(["remote_capacity_review", "remote_isolation_review"])
    return keys


def template(apk, source):
    review = dict(hashes=dict(apk=beta_gate.digest(apk), source=beta_gate.digest(source)),
                  critical_issues=None, background_push=False, remote_collectors=False,
                  owner="", stage_percent=0, completed_stages=[])
    review["evidence"] = {
        name: dict(passed=False, reference=name+".pdf", sha256="", reviewer="")
        for name in required(review)
    }
    return review


def verified(item, folder, owner, independent):
    if not isinstance(item, dict) or item.get("passed") is not True:
        return False
    name, reviewer = item.get("reference"), item.get("reviewer")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}\.(pdf|txt|json|md)", name):
        return False
    if not isinstance(reviewer, str) or not reviewer.strip():
        return False
    if independent and reviewer.strip().casefold() == owner.strip().casefold():
        return False
    path = folder / name
    try:
        return (not path.is_symlink() and path.is_file() and path.stat().st_size > 0
                and item.get("sha256") == beta_gate.digest(path))
    except OSError:
        return False


def check(apk, source, pilot, review, folder):
    if not isinstance(review, dict):
        review = {}
    result = beta_gate.assess(apk, source, pilot, review)
    blockers = set(result["blockers"])
    owner = review.get("owner")
    if not isinstance(owner, str) or not owner.strip():
        owner = ""
        blockers.add("owner")
    evidence = review.get("evidence")
    if not isinstance(evidence, dict):
        evidence = {}
    for name in required(review):
        if not verified(evidence.get(name), folder, owner, name.startswith("independent_")):
            blockers.add(name)
    for flag in ("remote_collectors", "background_push"):
        if type(review.get(flag)) is not bool:
            blockers.add(flag)
    current = review.get("stage_percent")
    past = review.get("completed_stages")
    if type(current) is not int or current not in STAGES or not isinstance(past, list):
        blockers.add("invalid_rollout")
    else:
        expected = STAGES[1:STAGES.index(current)+1]
        if len(past) != len(expected):
            blockers.add("stage_history")
        for percent, item in zip(expected, past):
            if not (isinstance(item, dict) and type(item.get("percent")) is int
                    and item["percent"] == percent
                    and type(item.get("hours")) is int and item["hours"] >= 24
                    and type(item.get("users")) is int and item["users"] > 0
                    and all(type(item.get(field)) is int and item[field] == 0
                            for field in ("critical", "data_loss", "isolation_errors"))
                    and verified(item, folder, owner, False)):
                blockers.add("stop_at_stage_"+str(percent))
    result.update(
        decision="HOLD" if blockers else "READY_FOR_HUMAN_REVIEW",
        blockers=sorted(blockers),
        next_percent_for_review=None if blockers or current == 100 else STAGES[STAGES.index(current)+1],
    )
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for key in ("apk", "source", "pilot", "review"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--init", action="store_true")
    args = parser.parse_args()
    if args.init:
        with args.review.open("x", encoding="utf8") as stream:
            json.dump(template(args.apk, args.source), stream, indent=2)
    review = json.loads(args.review.read_text(encoding="utf8"))
    report = check(args.apk, args.source, args.pilot, review, args.review.parent)
    print(json.dumps(report, indent=2))
    raise SystemExit(2 if report["blockers"] else 0)
