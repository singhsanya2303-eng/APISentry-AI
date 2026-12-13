"""Verify expected research files before any model deserialization."""

import ast
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "research/models/http_payload_classifier/v1"


def expected_hashes():
    source = ROOT / "research/tests/test_http_payload_classifier_phase3.py"
    return next(
        ast.literal_eval(x.value)
        for x in ast.parse(source.read_text(encoding="utf8")).body
        if isinstance(x, ast.Assign)
        and any(
            isinstance(y, ast.Name) and y.id == "_EXPECTED_HASHES" for y in x.targets
        )
    )


def main():
    expected = expected_hashes()
    if not FOLDER.exists() and "--source-only" in sys.argv:
        print("SOURCE ONLY: frozen HTTP model files absent. No artifact coverage.")
        return
    bad = []
    for name, digest in expected.items():
        path = FOLDER / name
        if (
            not path.is_file()
            or hashlib.sha256(path.read_bytes()).hexdigest() != digest
        ):
            bad.append(name)
    if bad:
        raise SystemExit("Frozen files absent or mismatched: " + ", ".join(bad))
    print("Verified all six frozen-file digests.")


if __name__ == "__main__":
    main()
