"""Offline local administration. Stop the gateway before use."""

import hashlib, json, os, secrets, tempfile
from pathlib import Path
from getpass import getpass
from hosted import validate
from monitor import postgres
import time


def save(path, original, config):
    validate(config)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, suffix=".new", delete=False
    ) as f:
        tmp = Path(f.name)
        try:
            json.dump(config, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        except Exception:
            f.close()
            tmp.unlink(missing_ok=True)
            raise
    try:
        if path.read_bytes() != original:
            raise ValueError("Settings changed")
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def rotate(workspace, role):
    if role not in ("viewer", "analyst"):
        raise ValueError("Invalid role")
    token = secrets.token_urlsafe(36)
    keys = {digest: r for digest, r in workspace["keys"].items() if r != role}
    keys[hashlib.sha256(token.encode()).hexdigest()] = role
    workspace["keys"] = keys
    return token


def verify_source(workspace):
    if workspace.get("simulation"):
        return "Simulation only. No database configured."
    rows = postgres(int(time.time()), workspace["dsn"])
    return "Read succeeded. " + (
        "Recent traffic found." if rows else "No traffic in the last 15 minutes."
    )


def main():
    path = Path(os.environ.get("STUDIO_CONFIG", "workspaces.json"))
    if not path.is_file():
        print("Run Start-Workspaces.cmd first.")
        return
    raw = path.read_bytes()
    cfg = json.loads(raw)
    validate(cfg)
    print("Stop the gateway before editing. Restart it after changes.")
    print("Workspaces:", ", ".join(cfg))
    name = input("Workspace: ").strip()
    w = cfg[name]
    choice = input(
        "1 Check traffic | 2 Configure analysis API | 3 Replace role key | 4 Disable API | 5 Back up history | 6 Restore history | Enter to exit: "
    ).strip()
    if choice in ("5", "6"):
        from recovery import administer

        administer(name, w, choice == "6")
        return
    token = None
    if choice == "1":
        print(verify_source(w))
        return
    if choice == "2":
        if w.get("simulation"):
            print("Create a separate live workspace with configure.py.")
            return
        print(
            "Use a trusted HTTPS API connected to this exact database. Enables scheduled jobs and manual reviews."
        )
        w["models"] = {
            "origin": input("HTTPS origin: ").strip(),
            "api_key": getpass("Analysis key: ").strip(),
        }
    elif choice == "3":
        role = input("Replace ALL keys for which role (viewer/analyst)? ").strip()
        token = rotate(w, role)
    elif choice == "4":
        w.pop("models", None)
    else:
        return
    validate(cfg)
    if input("Type SAVE to apply: ").strip() != "SAVE":
        print("No changes saved.")
        return
    save(path, raw, cfg)
    print("Saved. Restart the gateway.")
    if token:
        print("Store this replacement key privately. It appears once:", token)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt):
        raise SystemExit(
            "Operation stopped. Check workspace name, settings, database access and file permissions."
        ) from None
