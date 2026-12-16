from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field


FindingStatus = Literal[
    "unverified", "pending_review", "verified", "false_positive", "accepted", "remediated"
]
FindingSeverity = Literal["informational", "low", "medium", "high", "critical"]
FindingConfidence = Literal["low", "medium", "high"]


class SecurityFindingUpdate(BaseModel):
    status: Optional[FindingStatus] = None
    severity: Optional[FindingSeverity] = None
    confidence: Optional[FindingConfidence] = None
    review_notes: Optional[str] = Field(None, max_length=4000)


class SecurityFindingResponse(BaseModel):
    id: int
    tenant_id: int
    asset_id: Optional[int] = None
    scan_job_id: Optional[int] = None
    observation_id: Optional[int] = None
    nipe_job_id: Optional[int] = None
    engagement_id: Optional[int] = None
    finding_type: str
    title: str
    description: str
    severity: str
    confidence: str
    status: str
    source: str
    evidence: Optional[str] = None
    verification_tier: Optional[str] = None
    specialist_family: Optional[str] = None
    evidence_bundle: Optional[Any] = None
    external_finding_id: Optional[str] = None
    risk_score: Optional[int] = None
    risk_level: Optional[str] = None
    risk_factors: Optional[str] = None
    cvss_score: Optional[float] = None
    cve: Optional[str] = None
    cwe: Optional[str] = None
    cpe: Optional[str] = None
    cve_ids: Optional[list[str]] = None
    max_cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    max_epss_score: Optional[float] = None
    is_kev: bool = False
    review_notes: Optional[str] = None
    reviewed_by: Optional[int] = None
    reviewed_at: Optional[datetime] = None
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True
