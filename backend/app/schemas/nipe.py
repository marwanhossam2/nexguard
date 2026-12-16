from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

NipeMode = Literal["network_only", "web_only", "network_and_web"]


class RestrictedEndpointRule(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)
    methods: list[Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]] = Field(
        ..., min_length=1
    )


class NipeLaunchRequest(BaseModel):
    human_confirmed: bool = False
    mode: NipeMode = "network_and_web"
    target_asset_ids: Optional[list[int]] = None
    allowed_ports: Optional[list[int]] = None
    restricted_endpoints: Optional[list[RestrictedEndpointRule]] = None
    allow_mutating_probes: bool = False
    allow_external_recon_tools: bool = False
    allow_infrastructure_scanning: bool = False
    requests_per_second: float = Field(1.0, gt=0.0, le=1.0)
    auth_headers: Optional[dict[str, str]] = None


class NipeAbortRequest(BaseModel):
    reason: Optional[str] = Field(None, max_length=500)


class NipeJobStatusResponse(BaseModel):
    id: int
    tenant_id: int
    engagement_id: int
    status: str
    mode: str
    scope_hash: str
    current_phase: Optional[str] = None
    progress: int
    active_agents_json: Optional[Any] = None
    logs_tail: Optional[str] = None
    error_message: Optional[str] = None
    abort_requested: int
    requested_by: int
    created_at: datetime
    started_at: Optional[datetime] = None
    heartbeat_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class NipeSyncResponse(BaseModel):
    imported: int
    updated: int
    total: int
