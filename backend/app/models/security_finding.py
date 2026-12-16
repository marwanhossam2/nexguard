from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.db.session import Base


class SecurityFinding(Base):
    __tablename__ = "security_findings"
    __table_args__ = (UniqueConstraint("observation_id", name="uq_security_findings_observation_id"),)

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), nullable=False, index=True)
    asset_id = Column(Integer, ForeignKey("cyber_assets.id"), nullable=True, index=True)
    scan_job_id = Column(Integer, ForeignKey("scan_jobs.id"), nullable=True, index=True)
    observation_id = Column(
        Integer, ForeignKey("scan_observations.id"), nullable=True, index=True
    )
    nipe_job_id = Column(Integer, ForeignKey("nipe_jobs.id"), nullable=True, index=True)
    engagement_id = Column(
        Integer, ForeignKey("pentest_engagements.id"), nullable=True, index=True
    )
    finding_type = Column(String(50), nullable=False, default="exposure")
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(50), nullable=False, default="informational")
    confidence = Column(String(50), nullable=False, default="high")
    status = Column(String(50), nullable=False, default="unverified")
    source = Column(String(50), nullable=False, default="nmap")
    evidence = Column(Text, nullable=True)
    # NIPE / AgntX-Hunter metadata
    verification_tier = Column(String(50), nullable=True, index=True)
    specialist_family = Column(String(100), nullable=True, index=True)
    evidence_bundle = Column(JSON, nullable=True)
    external_finding_id = Column(String(120), nullable=True, index=True)
    # Explainable exposure-risk score; not a vulnerability/CVSS rating.
    risk_score = Column(Integer, nullable=True, index=True)
    risk_level = Column(String(20), nullable=True, index=True)
    risk_factors = Column(Text, nullable=True)
    # CVSS / CVE / EPSS / CISA KEV enrichment
    cvss_score = Column(Float, nullable=True)
    cve = Column(Text, nullable=True)
    cwe = Column(String(50), nullable=True)
    cpe = Column(String(255), nullable=True)
    cve_ids = Column(JSON, nullable=True)
    max_cvss_score = Column(Float, nullable=True, index=True)
    cvss_vector = Column(String(150), nullable=True)
    max_epss_score = Column(Float, nullable=True)
    is_kev = Column(Boolean, nullable=False, default=False, index=True)
    review_notes = Column(Text, nullable=True)
    reviewed_by = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), onupdate=func.now(), nullable=True)

    tenant = relationship("Tenant")
    asset = relationship("CyberAsset")
    scan_job = relationship("ScanJob")
    observation = relationship("ScanObservation")
    nipe_job = relationship("NipeJob")
    engagement = relationship("PentestEngagement")
    reviewer = relationship("User", foreign_keys=[reviewed_by])
