"""Offline, labeled Studio scenarios. No HTTP, database or model dependency."""

from monitor import analyze, RULES
import json

END = 1800000000


def events(
    n=1,
    *,
    status=200,
    ms=25,
    actor="person",
    policy=None,
    peer="client",
    distinct=False,
):
    return [
        (
            END - 10,
            "GET",
            f"/orders/{i if distinct else 1}",
            peer,
            status,
            ms,
            actor,
            policy,
        )
        for i in range(n)
    ]


def cases():
    # Each label refers to the named rule only. Labels include context absent from the logs.
    yield "Policy mismatch", [
        ("denied read returned data", True, events(policy=0)),
        ("denied write status 204", True, events(status=204, policy=0)),
        ("enforced denial", False, events(status=403, policy=0)),
        ("redacted error envelope with 200", False, events(policy=0)),
        ("unrecorded known violation", True, events()),
        ("permitted read", False, events(policy=1)),
    ]
    yield "Object access", [
        ("confirmed unapproved series", True, events(4, distinct=True)),
        ("repeated single order", False, events(4)),
        ("owner", False, events(4, distinct=True, policy=1)),
        ("shared folder", False, events(4, distinct=True, policy=2)),
        ("admin", False, events(4, distinct=True, policy=3)),
        ("legitimate export without policy", False, events(4, distinct=True)),
        ("known incident without identity", True, events(4, distinct=True, actor=None)),
        (
            "separate actors",
            False,
            sum([events(2, distinct=True, actor=str(i)) for i in range(3)], []),
        ),
    ]
    yield "Access denials", [
        ("confirmed repeat failure", True, events(9, status=401)),
        ("forbidden series", True, events(8, status=403)),
        ("expired session retries", False, events(8, status=401)),
        ("missing peer incident", True, events(10, status=403, peer="unknown")),
        ("ordinary denial", False, events(status=403)),
    ]
    yield "Request burst", [
        ("quota breach", True, events(120)),
        ("approved import", False, events(150)),
        ("ordinary reads", False, events(10)),
        ("lower quota breached", True, events(90)),
    ]
    yield "Server errors", [
        ("outage", True, events(5, status=500)),
        ("degraded boundary", True, events(5, status=503) + events(95)),
        ("quiet endpoint outage", True, events(3, status=503)),
        ("healthy", False, events(20)),
        ("client error", False, events(10, status=400)),
    ]
    yield "Slow responses", [
        ("sustained latency", True, events(20, ms=1400)),
        ("interactive timeout", True, events(8, ms=2000)),
        ("expected batch latency", False, events(25, ms=1300)),
        ("fast", False, events(30)),
        ("single slow sample", False, events(19) + events(ms=2500)),
    ]


def evaluate(detector=analyze):
    report = {}
    for name, fixtures in cases():
        outcomes = {k: [] for k in ("TP", "FP", "FN", "TN")}
        for title, expected, rows in fixtures:
            actual = any(
                f["kind"] == name for f in detector(rows, END, b"fixture")["findings"]
            )
            outcomes[
                ("T" if actual == expected else "F") + ("P" if actual else "N")
            ].append(title)
        counts = {k: len(v) for k, v in outcomes.items()}

        def ratio(other):
            n = counts["TP"] + counts[other]
            return round(counts["TP"] / n, 4) if n else None

        report[name] = dict(
            **counts, precision=ratio("FP"), recall=ratio("FN"), scenarios=outcomes
        )
    assert set(report) == set(RULES)
    return report


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
