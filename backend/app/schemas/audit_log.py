from datetime import datetime

from pydantic import BaseModel


class AuditLogResponse(BaseModel):
    id: int
    user_id: int | None
    action: str
    resource_type: str | None
    resource_name: str | None
    status: str
    details: str | None
    created_at: datetime

    model_config = {
        "from_attributes": True
    }


class AuditStatItem(BaseModel):
    label: str
    value: int


class AuditStatsResponse(BaseModel):
    activity_by_day: list[AuditStatItem]
    actions_by_type: list[AuditStatItem]
    status_breakdown: list[AuditStatItem]