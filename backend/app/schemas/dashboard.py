from datetime import datetime
from typing import Any

from pydantic import BaseModel

from app.schemas.audit_log import AuditStatsResponse


class LiveScanResponse(BaseModel):
    region: str
    results: dict[str, list[dict[str, Any]]]
    total_findings: int
    scanned_at: datetime


class LiveDashboardResponse(BaseModel):
    last_updated: datetime
    scan: LiveScanResponse | None
    audit_stats: AuditStatsResponse
