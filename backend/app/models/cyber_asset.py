from sqlalchemy import Column, Integer, String, Boolean, DateTime, ForeignKey, Text
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship

from app.db.session import Base


class CyberAsset(Base):
    __tablename__ = "cyber_assets"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False, index=True)
    asset_type = Column(String(100), nullable=False, index=True)  # server, endpoint, network_device, web_app, api
    classification = Column(String(100), nullable=True)  # public, internal, confidential, restricted
    criticality = Column(String(50), nullable=True, index=True)  # low, medium, high, critical
    owner = Column(String(255), nullable=True)
    network_identifier = Column(String(255), nullable=True, index=True)
    exposure_info = Column(Text, nullable=True)
    description = Column(Text, nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), onupdate=func.now(), nullable=True)

    # Relationships
    tenant = relationship("Tenant", back_populates="assets")

    def __repr__(self):
        return f"<CyberAsset(id={self.id}, name='{self.name}', type='{self.asset_type}')>"