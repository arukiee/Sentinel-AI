import ipaddress
import logging
import re
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Literal, NotRequired, TypedDict
from urllib.parse import urlsplit
from uuid import uuid4

import joblib
from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context

from backend.app.schemas.threat import (
    BaselineScore,
    Evidence,
    HostedAssessment,
    ThreatAnalysisRequest,
    ThreatAnalysisResponse,
)
from backend.app.services.hosted_assessment import assess_with_groq
from rag.guidance import GUIDANCE


LOGGER = logging.getLogger(__name__)
MODEL_PATH = Path(__file__).resolve().parents[3] / "ml/artifacts/phishing_classifier.joblib"
LIMITATION = "The baseline score reflects dataset labels that include spam. It is not a verified phishing probability."
TEXT_INDICATORS = {
    "Urgency": re.compile(r"\b(?:urgent(?:ly)?|immediately|act now|within 24 hours|(?:account\s+)?suspend(?:ed|s|ing)?)\b", re.I),
    "Sensitive request": re.compile(r"\b(?:verify|confirm|enter|provide|update|reset|submit)\s+(?:(?:your|the|a)\s+)?(?:identity|password|account|security code|verification code|credentials)\b", re.I),
    "Payment request": re.compile(r"\b(?:wire transfer|bank transfer|purchase gift cards|payment required|new bank details)\b", re.I),
}
URL_PATTERN = re.compile(r"""https?://[^\s<>"']+""", re.I)


def utc_timestamp() -> str:
    return datetime.now(UTC).isoformat()


@lru_cache(maxsize=1)
def load_baseline():
    # Joblib deserializes executable objects. Only load the locally trained artifact.
    return joblib.load(MODEL_PATH)


def score_email(content: str) -> BaselineScore | None:
    if not MODEL_PATH.is_file():
        return None
    try:
        model = load_baseline()
        positive = list(model.classes_).index(1)
        score = float(model.predict_proba([content])[0, positive])
        return BaselineScore(dataset_positive_score=score, limitation=LIMITATION)
    except Exception:
        LOGGER.warning("The local email baseline could not produce a score")
        return None


def url_indicators(url: str):
    try:
        parts = urlsplit(url)
        hostname = parts.hostname
    except ValueError:
        return
    if not hostname:
        return
    if parts.scheme == "http":
        yield "HTTP URL"
    if parts.username is not None:
        yield "URL user information"
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        return
    yield "IP address URL"


def find_evidence(content: str) -> list[Evidence]:
    spans = {}
    for indicator, pattern in TEXT_INDICATORS.items():
        match = pattern.search(content)
        if match:
            spans[indicator] = match.span()
    for match in URL_PATTERN.finditer(content):
        url = match.group().rstrip(".,;!?)")
        for indicator in url_indicators(url):
            if indicator == "HTTP URL":
                spans.setdefault(indicator, (match.start(), match.start() + len("http://")))
                continue
            # Keep only the host or @ separator in the report, excluding credentials and queries.
            scheme, remainder = url.split("://", 1)
            authority = re.split(r"[/?#]", remainder, maxsplit=1)[0]
            host = authority.rsplit("@", 1)[-1]
            end = match.start() + len(scheme) + len("://") + len(authority)
            start = end - len(host)
            span = (start - 1, start) if indicator == "URL user information" else (start, end)
            spans.setdefault(indicator, span)
    return [
        Evidence(indicator=indicator, quote=content[start:end], start=start, end=end, guidance=GUIDANCE[indicator])
        for indicator, (start, end) in sorted(spans.items(), key=lambda item: item[1][0])
    ]


class InvestigationState(TypedDict):
    request: ThreatAnalysisRequest
    baseline: NotRequired[BaselineScore | None]
    evidence: NotRequired[list[Evidence]]
    assessment: NotRequired[HostedAssessment | None]
    report: NotRequired[ThreatAnalysisResponse]


def detect(state: InvestigationState):
    request = state["request"]
    return {"baseline": score_email(request.content) if request.input_type == "email" else None}


def inspect_submission(state: InvestigationState):
    return {"evidence": find_evidence(state["request"].content)}


def assessment_route(state: InvestigationState) -> Literal["assess", "build_report"]:
    return "assess" if state["evidence"] else "build_report"


def assess(state: InvestigationState):
    return {"assessment": assess_with_groq(state["evidence"])}


def build_report(state: InvestigationState):
    evidence = state["evidence"]
    indicators = {item.indicator for item in evidence}
    action_requested = bool(indicators & {"Sensitive request", "Payment request"})
    if action_requested and len(indicators) > 1:
        risk = "high"
    elif evidence:
        risk = "medium"
    else:
        risk = "pending"

    report = ThreatAnalysisResponse(
        status="pending_review",
        input_type=state["request"].input_type,
        message="Indicators identified for analyst review." if evidence else "Insufficient evidence to assess risk.",
        risk_level=risk,
        investigation_id=str(uuid4()),
        created_at=utc_timestamp(),
        evidence=evidence,
        baseline=state["baseline"],
        assessment=state.get("assessment"),
        recommendation="Verify the request through a trusted channel before acting.",
    )
    return {"report": report}


workflow = (
    StateGraph(InvestigationState)
    .add_node(detect)
    .add_node(inspect_submission)
    .add_node(assess)
    .add_node(build_report)
    .add_edge(START, "detect")
    .add_edge("detect", "inspect_submission")
    .add_conditional_edges("inspect_submission", assessment_route)
    .add_edge("assess", "build_report")
    .add_edge("build_report", END)
    .compile()
)


def analyze_threat(request: ThreatAnalysisRequest) -> ThreatAnalysisResponse:
    with tracing_context(enabled=False):
        return workflow.invoke({"request": request})["report"]
