from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime


class CyberAssetBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    asset_type: str = Field(..., min_length=1, max_length=100)
    classification: Optional[str] = Field(None, max_length=100)
    criticality: Optional[str] = Field(None, max_length=50)
    owner: Optional[str] = Field(None, max_length=255)
    network_identifier: Optional[str] = Field(None, max_length=255)
    exposure_info: Optional[str] = None
    description: Optional[str] = None
    is_active: bool = True


class CyberAssetCreate(CyberAssetBase):
    tenant_id: int


class CyberAssetUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=255)
    asset_type: Optional[str] = Field(None, min_length=1, max_length=100)
    classification: Optional[str] = Field(None, max_length=100)
    criticality: Optional[str] = Field(None, max_length=50)
    owner: Optional[str] = Field(None, max_length=255)
    network_identifier: Optional[str] = Field(None, max_length=255)
    exposure_info: Optional[str] = None
    description: Optional[str] = None
    is_active: Optional[bool] = None


class CyberAssetResponse(CyberAssetBase):
    id: int
    tenant_id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True