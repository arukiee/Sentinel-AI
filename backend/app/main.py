
import os
import secrets
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.staticfiles import StaticFiles

from backend.app.schemas.threat import (
    ApprovedFinding,
    ReviewRequest,
    ThreatAnalysisRequest,
    ThreatAnalysisResponse
)

from backend.app.services.investigations import (
    AlreadyReviewed,
    get_report,
    list_approved_findings,
    list_reports,
    review_report,
    save_report,
)
from backend.app.services.threat_service import analyze_threat


app = FastAPI(
    title="Sentinel AI",
    description="AI-powered security investigation platform",
    version="0.1.0"
)


@app.get("/")
def root():
    return {
        "message": "Sentinel AI is running!",
        "status": "operational",
        "version": "0.1.0"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy"
    }


@app.post(
    "/analyze",
    response_model=ThreatAnalysisResponse
)
def analyze_threat_endpoint(request: ThreatAnalysisRequest):
    report = analyze_threat(request)
    save_report(report)
    return report


@app.get("/investigations", response_model=list[ThreatAnalysisResponse])
def investigations(
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    return list_reports(limit, offset)


@app.get("/investigations/{investigation_id}", response_model=ThreatAnalysisResponse)
def investigation(investigation_id: str):
    report = get_report(investigation_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return report


@app.post("/investigations/{investigation_id}/review", response_model=ThreatAnalysisResponse)
def review_investigation(investigation_id: str, request: ReviewRequest):
    try:
        report = review_report(investigation_id, request)
    except AlreadyReviewed:
        raise HTTPException(status_code=409, detail="A different review is already recorded") from None
    if report is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return report


@app.get("/automation/approved", response_model=list[ApprovedFinding])
def approved_findings(
    authorization: Annotated[str | None, Header()] = None,
    after: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
):
    token = os.environ.get("SENTINEL_AUTOMATION_TOKEN")
    if not token:
        raise HTTPException(status_code=404, detail="Automation feed unavailable")
    expected = f"Bearer {token}".encode()
    if not secrets.compare_digest((authorization or "").encode(), expected):
        raise HTTPException(status_code=401, detail="Invalid automation credentials")
    return list_approved_findings(after, limit)


FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if FRONTEND_DIST.is_dir():
    app.mount("/dashboard", StaticFiles(directory=FRONTEND_DIST, html=True), name="dashboard")
