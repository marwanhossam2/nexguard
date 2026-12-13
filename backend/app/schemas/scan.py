from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field

ScannerName = Literal["nmap", "openvas"]


class ScanTargetCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    target: str = Field(..., min_length=1, max_length=255)
    target_type: str = Field("host", min_length=1, max_length=50)
    authorization_reference: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    is_active: bool = True
    tenant_id: int


class ScanTargetResponse(ScanTargetCreate):
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class ScanJobCreate(BaseModel):
    target_id: int
    scanner: ScannerName = "nmap"


class ScanJobResponse(BaseModel):
    id: int
    scanner: str
    status: str
    progress: int
    phase: Optional[str] = None
    target_id: int
    requested_by: int
    authorization_reference: str
    result_xml: Optional[str] = None
    external_task_id: Optional[str] = None
    external_report_id: Optional[str] = None
    error_message: Optional[str] = None
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None

    class Config:
        from_attributes = True
