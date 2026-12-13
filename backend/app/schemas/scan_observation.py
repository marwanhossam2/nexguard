from typing import Optional

from pydantic import BaseModel


class ScanObservationResponse(BaseModel):
    id: int
    job_id: int
    host: str
    port: Optional[int] = None
    protocol: Optional[str] = None
    state: Optional[str] = None
    service: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None

    class Config:
        from_attributes = True
