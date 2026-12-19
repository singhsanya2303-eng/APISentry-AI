"""Validate a private relay mapping offline. Emit counts only."""
import json
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

from hosted import validate
from remote_collector import receiver


def unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate key")
        result[key] = value
    return result


def check(config, routes):
    validate(config)
    if any(item.get("alerts") or item.get("models") or item.get("simulation")
           for item in config.values()):
        raise ValueError("Private lab requires isolated database workspaces only")
    keys = {key for workspace in config.values() for key in workspace["keys"]}
    for route in routes:
        if route["sha256"] in keys:
            raise ValueError("Receiver keys must be independent")
    if {w["capture_project"] for w in config.values()} != {r["project"] for r in routes}:
        raise ValueError("Mismatched projects")
    with tempfile.TemporaryDirectory() as tmp, patch.object(Path,"home",return_value=Path(tmp)):
        receiver(routes)
    return dict(workspaces=len(config), trusted=sum(r.get("trust",False) for r in routes),
                network_tested=False)


if __name__ == "__main__":
    try:
        def read(name):
            return json.loads((Path(sys.argv[1])/name).read_text(encoding="utf8"),object_pairs_hook=unique)
        print(json.dumps(check(read("workspaces.json"),read("receivers.json"))))
    except Exception:
        raise SystemExit("Lab configuration rejected. Check key separation, one-to-one projects and database settings.")
