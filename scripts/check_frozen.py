"""Verify expected research files before any model deserialization."""

import ast
import json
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


DATASET = ROOT / "research/datasets/raw/HttpParamsDataset-master.zip"
DATASET_HASH = "b67bbb66ac3e280584741c3ad234eb0c0f5ef6bd57017031afb295c7651fb7de"
TOKEN = ROOT / "backend/models/token_usage_classifier.joblib"
TOKEN_HASH = "a961152d18e905a135bd1d5cd6c64a9c8e4a44a40c114682fec0cc47e3ddc116"


def verify_file(path, digest):
    if not path.is_file() or path.is_symlink():
        raise SystemExit("Missing or linked artifact: " + path.name)
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise SystemExit("Artifact checksum mismatch: " + path.name)


def main():
    verify_file(TOKEN, TOKEN_HASH)
    print("Pinned token checkpoint verified. Training provenance remains unverified.")
    expected = expected_hashes()
    if not FOLDER.exists() and "--source-only" in sys.argv:
        print("SOURCE ONLY: frozen HTTP model files absent. No artifact coverage.")
        return
    bad = []
    for name, digest in expected.items():
        path = FOLDER / name
        if (
            path.is_symlink() or not path.is_file()
            or hashlib.sha256(path.read_bytes()).hexdigest() != digest
        ):
            bad.append(name)
    if bad:
        raise SystemExit("Frozen files absent or mismatched: " + ", ".join(bad))
    verify_file(DATASET, DATASET_HASH)
    metadata = json.loads((FOLDER / "metadata.json").read_text(encoding="utf8"))
    if metadata.get("dataset_sha256") != DATASET_HASH or metadata.get("research_only") is not True:
        raise SystemExit("Unexpected model provenance")
    print("Verified all six frozen-file digests and original dataset. Research only.")


if __name__ == "__main__":
    main()
