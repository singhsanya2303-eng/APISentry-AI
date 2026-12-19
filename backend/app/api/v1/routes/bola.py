from datetime import datetime, timezone
from pydantic import AwareDatetime
import logging
from typing import Optional
from fastapi import APIRouter, Depends, Query, HTTPException, status
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.schemas.bola import BolaDetectionResult
from app.detection.bola_detector import BolaDetectorConfig
from app.services.bola_analysis_service import analyze_traffic_for_bola
from app.services.bola_window import WindowResult, WindowTooLarge, analyze_window

router = APIRouter(prefix="/security/bola", tags=["BOLA Security Analysis"])
logger = logging.getLogger("apisentry.api.bola")


@router.get("/analyze", response_model=BolaDetectionResult)
def analyze_bola_traffic(
    start_time: Optional[datetime] = Query(None, description="Start time filter (UTC)"),
    end_time: Optional[datetime] = Query(None, description="End time filter (UTC)"),
    method: Optional[str] = Query(None, description="HTTP method filter (e.g. GET, POST)"),
    path: Optional[str] = Query(None, description="URI path filter"),
    status_code: Optional[int] = Query(None, ge=100, le=599, description="HTTP status code filter (100..599)"),
    client_ip: Optional[str] = Query(None, description="Client IP filter"),
    page: int = Query(1, ge=1, description="Page number for traffic query"),
    page_size: int = Query(200, ge=1, le=500, description="Page size for traffic query"),
    min_distinct_objects: Optional[int] = Query(None, ge=2, le=100, description="Minimum distinct objects threshold override"),
    min_extraction_confidence: Optional[float] = Query(None, ge=0.0, le=1.0, description="Extraction confidence threshold override"),
    db: Session = Depends(get_db)
) -> BolaDetectionResult:
    """
    Legacy single-page analysis. Identity may come from unverified query labels.
    Use /window for cross-page detection based on server-recorded identities.
    Returns HTTP 200 with structured analysis verdict and evidence details on success,
    or HTTP 500 when database errors prevent reliable security analysis.
    """
    norm_method = method.upper() if method else None

    detector_config = None
    if min_distinct_objects is not None or min_extraction_confidence is not None:
        kwargs = {}
        if min_distinct_objects is not None:
            kwargs["min_distinct_objects"] = min_distinct_objects
        if min_extraction_confidence is not None:
            kwargs["min_extraction_confidence"] = min_extraction_confidence
        detector_config = BolaDetectorConfig(**kwargs)

    try:
        return analyze_traffic_for_bola(
            start_time=start_time,
            end_time=end_time,
            method=norm_method,
            path=path,
            status_code=status_code,
            client_ip=client_ip,
            page=page,
            page_size=page_size,
            detector_config=detector_config,
            db=db
        )
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("BOLA analysis failed (%s)", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="BOLA analysis could not be completed.",
        ) from exc


@router.get("/window", response_model=WindowResult)
def analyze_bola_window(
    minutes: int = Query(60, ge=1, le=1440),
    end_time: Optional[AwareDatetime] = Query(None, description="Exclusive end, defaults to now"),
    db: Session = Depends(get_db),
) -> WindowResult:
    """Analyze up to 5,000 rows across pages. Only stored actors count toward alerts.

    Missing actor count covers object requests without a stored identity.
    A candidate is a pattern of access, not proof of an authorization violation.
    """
    try:
        return analyze_window(db, end_time or datetime.now(timezone.utc), minutes)
    except WindowTooLarge as exc:
        raise HTTPException(422, "More than 5000 rows. Choose a shorter window.") from exc
    except OverflowError as exc:
        raise HTTPException(422, "Time range outside supported dates.") from exc
    except Exception as exc:
        logger.error("BOLA window analysis failed (%s)", type(exc).__name__)
        raise HTTPException(500, "BOLA analysis could not be completed.") from exc
