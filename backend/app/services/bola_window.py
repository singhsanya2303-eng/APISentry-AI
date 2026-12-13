"""Single-snapshot analysis of a bounded UTC interval."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.bola_detector import BolaDetector, BolaDetectorConfig
from app.models.traffic import APITrafficLog as Log
from app.schemas.bola import BolaDetectionResult
from app.services.resource_extractor import extract_resource_access_event

MAX_ROWS = 5000


class WindowTooLarge(ValueError):
    pass


class WindowResult(BolaDetectionResult):
    start_time: datetime
    end_time: datetime
    missing_actor_count: int


def analyze_window(db: Session, end_time: datetime, minutes: int) -> WindowResult:
    """Use [start, end). A partial sample must never produce a clean verdict."""
    if end_time.utcoffset() is None or not 1 <= minutes <= 1440:
        raise ValueError("Expected a timezone-aware end and 1-1440 minutes")
    end = end_time.astimezone(timezone.utc)
    start = end - timedelta(minutes=minutes)
    # Exclude query parameters entirely. Only use the server's saved identity.
    statement = (
        select(Log.request_id, Log.timestamp, Log.method, Log.path,
               Log.client_ip, Log.status_code, Log.actor_id)
        .where(Log.timestamp >= start, Log.timestamp < end)
        .order_by(Log.timestamp, Log.id)
        .limit(MAX_ROWS + 1)
    )
    rows = db.execute(statement).all()
    if len(rows) > MAX_ROWS:
        raise WindowTooLarge

    events = []
    missing = 0
    for row in rows:
        event = extract_resource_access_event(
            request_id=row.request_id, timestamp=row.timestamp, method=row.method,
            path=row.path, client_ip=row.client_ip, status_code=row.status_code,
        )
        event.actor_id = (row.actor_id or "").strip() or None
        if event.has_object_reference and not event.actor_id:
            missing += 1
        events.append(event)

    # SQL already applied the exact interval, including windows over 60 minutes.
    result = BolaDetector(BolaDetectorConfig(time_window_minutes=None)).analyze_events(events)
    return WindowResult(**result.model_dump(), start_time=start, end_time=end,
                        missing_actor_count=missing)
