from sqlalchemy import Column, ForeignKey, Integer, String
from sqlalchemy.orm import relationship

from app.db.session import Base


class ScanObservation(Base):
    __tablename__ = "scan_observations"

    id = Column(Integer, primary_key=True, index=True)
    job_id = Column(Integer, ForeignKey("scan_jobs.id"), nullable=False, index=True)
    host = Column(String(255), nullable=False, index=True)
    port = Column(Integer, nullable=True)
    protocol = Column(String(20), nullable=True)
    state = Column(String(50), nullable=True)
    service = Column(String(100), nullable=True)
    product = Column(String(255), nullable=True)
    version = Column(String(100), nullable=True)
    cpe = Column(String(255), nullable=True)

    job = relationship("ScanJob", back_populates="observations")
