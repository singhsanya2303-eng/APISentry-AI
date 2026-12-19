"""Source-only regression run. Model-absent coverage is identified explicitly."""

from pathlib import Path
import os, subprocess, sys

ROOT = Path(__file__).resolve().parents[1]
FROZEN = ROOT / "research/models/http_payload_classifier/v1"


def main():
    env = dict(
        os.environ,
        PYTHONPATH=str(ROOT / "backend"),
        OPENBLAS_NUM_THREADS="1",
        OMP_NUM_THREADS="1",
        MKL_NUM_THREADS="1",
    )

    def run(*args):
        subprocess.run([sys.executable, *args], cwd=ROOT, env=env, check=True)

    for rel in (
        "src/services/review.js",
        "src/services/checkCoverage.js",
        "src/components/SecurityReview.css",
        "tests/securityReview.test.mjs",
    ):
        if (ROOT / "frontend" / rel).read_bytes() != (
            ROOT / "studio/ui" / rel
        ).read_bytes():
            raise SystemExit("Review contract drift: " + rel)
    options = ["--source-only"] if sys.argv[1:] == ["--source-only"] else []
    run("scripts/check_frozen.py", *options)
    tests = ["-m", "pytest", "-q", "-p", "no:cacheprovider", "--tb=short"]
    run(
        *tests,
        "backend/tests",
        "--ignore=backend/tests/test_mitigation_policy_lifecycle_persistence.py"
    )
    research = []
    if options and not FROZEN.exists():
        print(
            "Two strict frozen-file tests require the absent six-file bundle. Run --strict for release validation.",
            flush=True,
        )
        research = [
            "--deselect=research/tests/test_http_payload_classifier_phase3.py::test_artifacts_unchanged_during_phase3",
            "--deselect=research/tests/test_http_payload_classifier_phase3.py::test_fresh_process_loading_and_determinism",
        ]
    run(*tests, "research/tests", *research)
    run("scripts/verify_postgres.py")


if __name__ == "__main__":
    main()
