from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime


class AuditLogBase(BaseModel):
    action: str = Field(..., min_length=1, max_length=100)
    resource: Optional[str] = Field(None, max_length=100)
    resource_id: Optional[int] = None
    details: Optional[str] = None
    ip_address: Optional[str] = Field(None, max_length=45)
    user_agent: Optional[str] = Field(None, max_length=500)


class AuditLogCreate(AuditLogBase):
    user_id: Optional[int] = None
    tenant_id: Optional[int] = None


class AuditLogResponse(AuditLogBase):
    id: int
    user_id: Optional[int] = None
    tenant_id: Optional[int] = None
    created_at: datetime

    class Config:
        from_attributes = True