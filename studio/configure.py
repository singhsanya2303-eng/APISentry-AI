"""Interactive local setup. Credentials are never passed as shell arguments."""

import json, hashlib, os, secrets, re
from getpass import getpass
from pathlib import Path


def ask(prompt):
    return input(prompt + " [y/N] ").strip().lower() == "y"


def main():
    if os.name == "posix":
        os.umask(0o077)
    path = Path("workspaces.json")
    config = json.loads(path.read_text()) if path.exists() else {}
    name = input("New lowercase workspace slug: ").strip()
    if not re.fullmatch("[a-z][a-z0-9_-]{0,30}", name) or name in config:
        raise SystemExit("Invalid or existing workspace. Use a fresh name.")
    workspace = {"keys": {}}
    if ask("Use real PostgreSQL traffic?"):
        if ask("Import from the SDK on this machine into a dedicated database?"):
            workspace["capture_project"] = input(
                "Exact project from install(app, project=...): "
            ).strip()
            workspace["dsn"] = getpass(
                "Dedicated psycopg DSN (traffic SELECT + INSERT and sequence USAGE): "
            ).strip()
        else:
            workspace["dsn"] = getpass("Read-only psycopg DSN: ").strip()
        if ask("Check traffic permissions now without reading traffic rows?"):
            from db_access import inspect_access

            try:
                issues = inspect_access(workspace["dsn"], "capture_project" in workspace)
            except Exception:
                raise SystemExit(
                    "Permission check unavailable. Check connection, TLS and migrations. "
                    "No changes written."
                ) from None
            if issues:
                raise SystemExit(
                    "\n".join(issues) + "\nSee HOSTING.md. No changes written."
                )
            print("Traffic permissions match. Verify workspace isolation separately.")
        if ask(
            "Enable manual reviews and scheduled trend and clustering jobs on this workspace's HTTPS API?"
        ):
            workspace["models"] = {
                "origin": input("Trusted API origin: ").strip(),
                "api_key": getpass("Analysis API key: "),
            }
        if ask("Send high priority alerts using SMTP over TLS?"):
            workspace.setdefault("alerts", {})["email"] = {
                "host": input("SMTP host: ").strip(),
                "port": 465,
                "user": input("Account: ").strip(),
                "password": getpass("SMTP app password: "),
                "sender": input("From address: ").strip(),
                "recipient": input("One destination address: ").strip(),
            }
        if ask("Enable signed HTTPS webhooks?"):
            workspace.setdefault("alerts", {})["webhook"] = {
                "url": getpass("Webhook URL: ").strip(),
                "signing_key": getpass("Shared signing secret (32+ characters): "),
            }
    else:
        workspace["simulation"] = True
    credentials = {}
    for role in ("viewer", "analyst"):
        token = secrets.token_urlsafe(36)
        credentials[role] = token
        workspace["keys"][hashlib.sha256(token.encode()).hexdigest()] = role
    config[name] = workspace
    from hosted import validate

    try:
        validate(config)
    except Exception:
        raise SystemExit("Invalid configuration. No changes written.") from None
    temp = path.with_suffix(".new")
    with temp.open("x") as f:
        json.dump(config, f, indent=2)
    temp.replace(path)
    print("Save these keys privately now. They are stored only as hashes.")
    for role, key in credentials.items():
        print(role, key)


if __name__ == "__main__":
    main()
