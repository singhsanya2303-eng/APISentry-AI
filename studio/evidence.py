"""Score local synthetic scenarios. No network, saved traffic or model files."""
import argparse
import csv
import json
from pathlib import Path

from monitor import RULES, analyze
from quality import END, cases, events


def suite():
    for rule, group in cases():
        for title, expected, rows in group:
            yield rule, title, expected, rows
    yield "Object access", "Approved export with shared grant", False, events(10, distinct=True, policy=2)
    yield "Object access", "Approved export with admin grant", False, events(10, distinct=True, policy=3)
    yield "Object access", "Unapproved distinct reads at boundary", True, events(3, distinct=True)
    yield "Object access", "Two unapproved reads below series threshold", True, events(2, distinct=True)
    yield "Policy mismatch", "Denied request enforced as forbidden", False, events(status=403, policy=0)
    yield "Policy mismatch", "Known denied success missing actor", True, events(actor=None, policy=0)
    yield "Policy mismatch", "Recorded denial returned content", True, events(status=201, policy=0)
    yield "Access denials", "Seven routine retries", False, events(7, status=401)
    yield "Access denials", "Eight confirmed denials across statuses", True, events(4,status=401)+events(4,status=403)
    yield "Request burst", "Ordinary client below quota", False, events(119)
    split = [(END-61, *r[1:]) for r in events(60)] + events(60)
    yield "Request burst", "Unapproved burst split across minute bins", True, split
    yield "Server errors", "Five errors below agreed rate threshold", False, events(5,status=500)+events(96)
    yield "Server errors", "Five consecutive upstream failures", True, events(5,status=502)
    yield "Slow responses", "Healthy response below latency target", False, events(20,ms=999)
    yield "Slow responses", "Interactive response at latency limit", True, events(20,ms=1000)


def scenario_id(rule, title):
    import hashlib
    return hashlib.sha256((rule + "|" + title).encode()).hexdigest()[:16]


def sheet(path):
    with path.open("x", newline="", encoding="utf8") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(["id", "rule", "context", "expected"])
        for rule, title, _, _ in suite():
            writer.writerow([scenario_id(rule, title), rule, title, ""])


def read_labels(path):
    expected = {scenario_id(rule, title):(rule, title) for rule, title, _, _ in suite()}
    labels = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            key = row.get("id")
            if (key in labels or key not in expected or row.get("expected") not in {"0","1"}
                    or expected[key] != (row.get("rule"), row.get("context"))):
                raise ValueError("Use each supplied scenario once with an unchanged ID and context and a 0 or 1 label.")
            labels[key] = row["expected"] == "1"
    if labels.keys() != expected.keys():
        raise ValueError("Incomplete review")
    return labels


def score(labels=None):
    groups = {rule:{k:[] for k in ("TP","TN","FP","FN")} for rule in RULES}
    for rule, title, expected, rows in suite():
        if labels is not None:
            expected = labels[scenario_id(rule, title)]
        got = any(f["kind"] == rule for f in analyze(rows, END, b"fixture")["findings"])
        groups[rule][("T" if got == expected else "F") + ("P" if got else "N")].append(title)
    results = {}
    for rule, group in groups.items():
        counts = {k:len(v) for k,v in group.items()}
        tp = counts["TP"]
        def ratio(other):
            return round(tp / (tp + other), 4) if tp + other else None
        results[rule] = dict(**counts, precision=ratio(counts["FP"]), recall=ratio(counts["FN"]),
                             false_alarms=group["FP"], misses=group["FN"])
    return {"labels":"supplied" if labels is not None else "synthetic reference",
            "advisory":True,"cases":sum(1 for _ in suite()),"rules":results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--sheet",type=Path)
    group.add_argument("--labels",type=Path)
    args = parser.parse_args()
    if args.sheet:
        sheet(args.sheet)
    else:
        print(json.dumps(score(read_labels(args.labels) if args.labels else None), indent=2))
