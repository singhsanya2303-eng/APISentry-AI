"""Internal child of verify_postgres. Start the real FastAPI app on the temporary DB."""

import os
from datetime import datetime, timezone
from fastapi.testclient import TestClient
from app.main import app
from app.core.config import settings


def main():
    if os.environ.get("BATCH1_TEMP_CLUSTER") != "yes" or settings.AUTO_CREATE_SCHEMA:
        raise SystemExit("Run through scripts/verify_postgres.py only")
    from sqlalchemy.engine import make_url

    u = make_url(settings.get_database_url())
    if (
        u.host != "127.0.0.1"
        or u.database != "apisentry_gateb_retry"
        or u.username != "batch_admin"
    ):
        raise SystemExit("Expected isolated test cluster")
    with TestClient(app) as client:
        for route in ("/health", "/ready"):
            if client.get(route).status_code != 200:
                raise RuntimeError(route)
        params = {"minutes": 60, "end_time": datetime.now(timezone.utc).isoformat()}
        for check in ("bola", "behavior", "bruteforce", "rate-anomaly"):
            url = "/api/v1/security/" + check + "/window"
            if client.get(url, params=params).status_code not in (401, 403):
                raise RuntimeError("Missing authorization boundary: " + check)
            r = client.get(
                url, params=params, headers={"X-API-Key": os.environ["API_KEY"]}
            )
            if r.status_code != 200:
                raise RuntimeError(f"{check} returned {r.status_code}")
            data = r.json()
            if data.get("window_count", data.get("analyzed_event_count", 0)) < 32:
                raise RuntimeError("Fixture records not analyzed: " + check)
        print(
            "Application startup, readiness, authentication and four window checks passed."
        )


if __name__ == "__main__":
    main()
