from typing import Literal
from pydantic import BaseModel, Field, field_validator


class ThreatAnalysisRequest(BaseModel):
    content: str = Field(
        ...,
        min_length=10,
        max_length=10000,
        description="Suspicious email content, URL text, or security alert"
    )

    input_type: Literal["email", "url", "alert"]

    @field_validator("content")
    @classmethod
    def validate_content(cls, content: str) -> str:
        if len(content.strip()) < 10:
            raise ValueError("Enter at least 10 characters of content")
        return content


class Evidence(BaseModel):
    indicator: str
    quote: str
    start: int
    end: int
    guidance: str


class BaselineScore(BaseModel):
    dataset_positive_score: float
    limitation: str


class HostedAssessment(BaseModel):
    hypothesis: Literal["credential_phishing", "payment_fraud", "suspicious_link", "inconclusive"]
    indicators: list[str]


class ReviewRequest(BaseModel):
    decision: Literal["approve", "reject"]
    note: str = Field(min_length=1, max_length=1000)

    @field_validator("note")
    @classmethod
    def validate_note(cls, note: str) -> str:
        if not note.strip():
            raise ValueError("Enter a review note")
        return note.strip()


class Review(ReviewRequest):
    reviewed_at: str


class ApprovedFinding(BaseModel):
    sequence: int
    investigation_id: str
    input_type: Literal["email", "url", "alert"]
    risk_level: Literal["low", "medium", "high", "critical", "pending"]
    approved_at: str


class ThreatAnalysisResponse(BaseModel):
    status: str
    input_type: Literal["email", "url", "alert"]
    message: str
    threat_detected: bool | None = None
    risk_level: Literal["low", "medium", "high", "critical", "pending"]
    investigation_id: str
    created_at: str
    evidence: list[Evidence]
    baseline: BaselineScore | None = None
    assessment: HostedAssessment | None = None
    recommendation: str
    review: Review | None = None
