from sqlalchemy import Boolean, Column, DateTime, Float, Integer, JSON, String
from sqlalchemy.sql import func

from app.db.session import Base


class CveCache(Base):
    """Local-first cache for NVD CVE, CVSS, EPSS, and CISA KEV lookups."""

    __tablename__ = "cve_cache"

    id = Column(Integer, primary_key=True, index=True)
    lookup_key = Column(String(255), nullable=False, unique=True, index=True)
    cves_json = Column(JSON, nullable=False, default=list)
    max_cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(150), nullable=True)
    max_epss_score = Column(Float, nullable=True)
    is_kev = Column(Boolean, nullable=False, default=False)
    fetched_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
