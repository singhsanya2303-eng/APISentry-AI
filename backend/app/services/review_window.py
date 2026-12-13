"""Bound the retrieval once before passing rows to each existing detector."""
from datetime import timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import select

from app.models.traffic import APITrafficLog as Log

MAX_RECORDS = 5000


def review_window(db, end_time, minutes, analyze):
    if end_time.utcoffset() is None or not 1 <= minutes <= 1440:
        raise HTTPException(422, "Choose a timezone-aware interval within 24 hours.")
    try:
        end = end_time.astimezone(timezone.utc)
        start = end - timedelta(minutes=minutes)
    except OverflowError:
        raise HTTPException(422, "Date range not supported.") from None
    statement = (
        select(Log)
        .where(Log.timestamp >= start, Log.timestamp < end)
        .order_by(Log.timestamp.desc(), Log.id.desc())
        .limit(MAX_RECORDS + 1)
    )
    records = db.scalars(statement).all()
    if len(records) > MAX_RECORDS:
        raise HTTPException(422, "More than 5000 requests. Select a shorter interval.")
    result = analyze(db=db, start_time=start, end_time=end, window_records=records)
    return dict(result.model_dump(), window_count=len(records))
