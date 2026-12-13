from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.v1.routes.bola import router
from app.db.session import get_db
from app.models.traffic import APITrafficLog as Log
from app.schemas.bola import DetectionVerdict
from app.services import bola_window, traffic_service
from app.utils.middleware import RequestLoggingMiddleware

END = datetime(2025, 1, 2, tzinfo=timezone.utc)
URL = "/security/bola/window"


@pytest.fixture
def sessions():
    engine = create_engine("sqlite://", poolclass=StaticPool,
                           connect_args={"check_same_thread": False})
    Log.__table__.create(engine)
    try:
        yield sessionmaker(bind=engine)
    finally:
        engine.dispose()


def make_app(sessions):
    app = FastAPI()
    app.include_router(router)

    def database():
        with sessions() as db:
            yield db

    app.dependency_overrides[get_db] = database
    return app


def record(i, actor="member", age=1, obj=None):
    return Log(request_id=str(i), method="GET", path=f"/orders/{obj or i}",
               timestamp=END - timedelta(minutes=age), actor_id=actor,
               query_params={"actor_id": "untrusted"}, client_ip="127.0.0.1",
               status_code=200, response_time_ms=1)


def test_cross_page_and_half_open_interval(sessions):
    with sessions() as db:
        db.add_all([record(1, age=120), record(2, age=60), record(3),
                    record(4, age=0), record(5, age=121)])
        db.add_all(record(i, actor=None, age=90) for i in range(10, 511))
        db.commit()
        result = bola_window.analyze_window(db, END, 120)
        assert result.analyzed_event_count == 504
        assert result.missing_actor_count == 501
        assert len(result.evidences) == 1
        assert result.evidences[0].request_ids == ["1", "2", "3"]
        assert result.evidences[0].actor_id == "member"


@pytest.mark.parametrize("actor", [None, "  "])
def test_query_identity_never_counts(sessions, actor):
    with sessions() as db:
        db.add_all(record(i, actor) for i in range(1, 4))
        db.commit()
        result = bola_window.analyze_window(db, END, 60)
        assert result.verdict == DetectionVerdict.INSUFFICIENT_EVIDENCE
        assert result.missing_actor_count == 3
        assert not result.evidences


def test_repeats_and_distinct_actors(sessions):
    with sessions() as db:
        db.add_all([record(1), record(2), record(3, obj=1), record(4, actor="other")])
        db.commit()
        assert not bola_window.analyze_window(db, END, 60).evidences


def test_capacity_and_offset(sessions, monkeypatch):
    monkeypatch.setattr(bola_window, "MAX_ROWS", 2)
    with sessions() as db, TestClient(make_app(sessions)) as client:
        db.add_all([record(1), record(2)])
        db.commit()
        params = {"end_time": "2025-01-02T05:30:00+05:30"}
        assert client.get(URL, params=params).json()["analyzed_event_count"] == 2
        db.add(record(3))
        db.commit()
        assert client.get(URL, params=params).status_code == 422


@pytest.mark.parametrize("params", [{"minutes": 0}, {"minutes": 1441},
                                    {"end_time": "2025-01-02T00:00:00"}])
def test_invalid_windows(sessions, params):
    with TestClient(make_app(sessions)) as client:
        assert client.get(URL, params=params).status_code == 422


def test_middleware_to_window(sessions, monkeypatch):
    monkeypatch.setattr(traffic_service, "SessionLocal", sessions)
    app = make_app(sessions)
    app.add_middleware(RequestLoggingMiddleware)

    @app.get("/orders/{number}")
    def order(number: int, request: Request):
        request.state.actor_id = "server-user"
        return {"number": number}

    with TestClient(app) as client:
        ids = []
        for number in range(1, 4):
            response = client.get(f"/orders/{number}", params={"actor_id": "client", "token": "dummy"})
            ids.append(response.headers["X-Request-ID"])
        with sessions() as db:
            rows = db.query(Log).order_by(Log.id).all()
            assert len(rows) == 3
            assert all("dummy" not in str(row.query_params) for row in rows)
        result = client.get(URL).json()
        assert result["evidences"][0]["actor_id"] == "server-user"
        assert result["evidences"][0]["request_ids"] == ids


def test_legacy_label_is_explicit(sessions):
    with sessions() as db:
        db.add_all(record(i, None) for i in range(1, 4))
        db.commit()
    with TestClient(make_app(sessions)) as client:
        body = client.get("/security/bola/analyze").json()
        assert "traffic page 1 only" in body["explanation"]
        assert "3 event(s) used unverified actor labels" in body["explanation"]


def test_failure_does_not_echo_exception(sessions, monkeypatch, caplog):
    def fail(*args, **kwargs):
        raise RuntimeError("synthetic-private-marker")

    monkeypatch.setattr(sessions.class_, "execute", fail)
    with TestClient(make_app(sessions)) as client:
        for endpoint in [URL, "/security/bola/analyze"]:
            response = client.get(endpoint)
            assert response.status_code == 500
            assert "synthetic-private-marker" not in response.text
    assert "synthetic-private-marker" not in caplog.text
