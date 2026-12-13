"""Run isolated tests with the active interpreter. Never load real settings."""

import os, sys, subprocess, tempfile, unittest, shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def run():
    os.chdir(ROOT)
    with tempfile.TemporaryDirectory() as d:
        os.environ.update(
            STUDIO_DATA=str(Path(d) / "data"),
            STUDIO_CONFIG=str(Path(d) / "settings.json"),
        )
        os.environ.pop("APISENTRY_READ_DSN", None)
        result = unittest.TextTestRunner().run(unittest.defaultTestLoader.discover("."))
        if not result.wasSuccessful() or result.skipped or not result.testsRun:
            raise SystemExit("Tests failed or skipped. Install requirements-test.txt.")
        subprocess.run([sys.executable, "launcher.py", "--check"], check=True)
        if "--ui" in sys.argv:
            node = shutil.which("node")
            if not node:
                raise SystemExit("Install Node 24 for UI tests.")
            subprocess.run(
                [node, "--test", *map(str, sorted(Path("ui/tests").glob("*.mjs")))],
                check=True,
            )
        print("Checks passed for this environment. Live connections were not tested.")


if __name__ == "__main__":
    run()
