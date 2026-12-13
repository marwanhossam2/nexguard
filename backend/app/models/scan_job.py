from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.db.session import Base


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id = Column(Integer, primary_key=True, index=True)
    scanner = Column(String(50), nullable=False, default="nmap")
    status = Column(String(50), nullable=False, default="pending", index=True)
    progress = Column(Integer, nullable=False, default=10)
    phase = Column(String(100), nullable=True)
    target_id = Column(Integer, ForeignKey("scan_targets.id"), nullable=False, index=True)
    requested_by = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    authorization_reference = Column(String(255), nullable=False)
    result_xml = Column(Text, nullable=True)
    # Remote job identifiers so long-running scans remain traceable.
    external_task_id = Column(String(100), nullable=True)
    external_report_id = Column(String(100), nullable=True)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    target_record = relationship("ScanTarget", back_populates="jobs")
    requested_by_user = relationship("User", back_populates="scan_jobs")
    observations = relationship("ScanObservation", back_populates="job", cascade="all, delete-orphan")
