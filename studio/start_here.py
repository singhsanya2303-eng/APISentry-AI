"""Guided entry point. The operator selects a source without hand-editing settings."""

from pathlib import Path
import subprocess, sys, re

ROOT = Path(__file__).resolve().parent


def choose():
    print("""
APISentry Studio 2.0  |  Start here

1  Monitor my FastAPI app on this computer
2  Open a PostgreSQL or team workspace
3  Explore a simulation with synthetic events
""")
    while True:
        choice = input("Select 1, 2 or 3: ").strip()
        if choice == "3":
            return ["studio.py"]
        if choice == "2":
            print(
                "Use your private workspace key. On first launch follow the prompts to set up a database and analyst access. Keep credentials on this computer."
            )
            return ["launcher.py"]
        if choice == "1":
            break
        print("Enter a number from 1 to 3.")
    while True:
        project = input("Project name [Personal]: ").strip() or "Personal"
        if re.fullmatch("[A-Za-z0-9_-]{1,32}", project):
            break
        print("Use 1 to 32 letters, digits, underscores or hyphens.")
    wheel = ROOT / "sdk" / "apisentry_local_capture-1.10.0-py3-none-any.whl"
    if not wheel.is_file():
        raise SystemExit(
            "SDK missing. Extract the complete Studio directory including sdk."
        )
    print(f"""
1. In your app's Python environment, run
   python -m pip install "{wheel}"

2. After app = FastAPI() and before startup, add
   import studio_capture
   studio_capture.install(app, project="{project}")

3. Restart your app under this OS account. Open a harmless route once.
   Studio reads the local queue. It does not connect to your app.
   The first scan is automatic. Check the Requests count and source state.
""")
    input("Press Enter to open the dashboard. You can finish setup while it waits.")
    return ["studio.py", "--capture", "--project", project]


def main():
    if sys.version_info < (3, 10):
        raise SystemExit("Install Python 3.12 and reopen Start-Here.cmd.")
    args = choose()
    return subprocess.call([sys.executable, *args], cwd=ROOT)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (EOFError, KeyboardInterrupt):
        raise SystemExit("Setup cancelled.")
