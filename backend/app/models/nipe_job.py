from sqlalchemy import Column, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.db.session import Base


class NipeJob(Base):
    """Tracks an isolated, scope-fenced NIPE (AgntX-Hunter) execution run."""

    __tablename__ = "nipe_jobs"

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), nullable=False, index=True)
    engagement_id = Column(
        Integer, ForeignKey("pentest_engagements.id"), nullable=False, index=True
    )
    status = Column(String(30), nullable=False, default="pending", index=True)
    mode = Column(String(50), nullable=False, default="network_and_web")
    scope_hash = Column(String(64), nullable=False)
    scope_json = Column(JSON, nullable=False)
    workspace_path = Column(String(500), nullable=True)
    agntx_run_id = Column(String(100), nullable=True)
    current_phase = Column(String(100), nullable=True)
    progress = Column(Integer, nullable=False, default=0)
    active_agents_json = Column(JSON, nullable=True)
    logs_tail = Column(Text, nullable=True)
    error_message = Column(Text, nullable=True)
    abort_requested = Column(Integer, nullable=False, default=0)
    requested_by = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    started_at = Column(DateTime(timezone=True), nullable=True)
    heartbeat_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    tenant = relationship("Tenant")
    engagement = relationship("PentestEngagement")
    requester = relationship("User", foreign_keys=[requested_by])
