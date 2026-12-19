from datetime import datetime, timezone, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from fastapi import HTTPException

from app.models.traffic import APITrafficLog
from app.services import review_window
from app.services.rate_anomaly_analysis_service import _fetch_traffic_records

END = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def db():
    engine = create_engine("sqlite://")
    APITrafficLog.__table__.create(engine)
    with Session(engine) as session:
        for i in range(504):
            session.add(APITrafficLog(
                request_id=str(i),timestamp=END-timedelta(seconds=i),method="GET",
                path="/orders/1",query_params={},client_ip="127.0.0.1",
                status_code=200,response_time_ms=10))
        session.commit()
        yield session
    engine.dispose()


def test_half_open_no_duplicates(db):
    def analyze(window_records, **kwargs):
        assert [x.request_id for x in window_records] == [str(i) for i in range(1,504)]
        return SimpleNamespace(model_dump=lambda: {})
    assert review_window.review_window(db, END, 15, analyze)["window_count"] == 503


def test_bounded_failure(db, monkeypatch):
    monkeypatch.setattr(review_window,"MAX_RECORDS",502)
    with pytest.raises(HTTPException) as exc:
        review_window.review_window(db, END, 15, None)
    assert exc.value.status_code==422


def test_rate_final_batch(db):
    rows=_fetch_traffic_records(db=db, page_size=200, max_records=451)
    assert len({x.id for x in rows})==451
