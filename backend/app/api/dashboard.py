from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.services.audit_service import get_audit_query
from app.core.dependencies import get_current_user
from app.database.database import get_db
from app.models.audit_log import AuditLog
from app.models.user import User
from app.schemas.audit_log import AuditStatItem, AuditStatsResponse
from app.schemas.dashboard import (
    LiveDashboardResponse,
    LiveScanResponse,
)
from app.services.scan_service import get_latest_scan_snapshot


router = APIRouter(
    prefix="/dashboard",
    tags=["Dashboard"],
)


def _build_audit_stats(logs: list[AuditLog]) -> AuditStatsResponse:
    activity_counter: dict[str, int] = {}
    action_counter: dict[str, int] = {}
    status_counter: dict[str, int] = {}

    for log in logs:
        created_at = log.created_at

        if created_at.tzinfo is None:
            created_at = created_at.replace(
                tzinfo=timezone.utc
            )

        day_label = created_at.strftime("%Y-%m-%d")
        activity_counter[day_label] = (
            activity_counter.get(day_label, 0) + 1
        )
        action_counter[log.action] = (
            action_counter.get(log.action, 0) + 1
        )
        status_counter[log.status] = (
            status_counter.get(log.status, 0) + 1
        )

    return AuditStatsResponse(
        activity_by_day=[
            AuditStatItem(label=label, value=value)
            for label, value in sorted(
                activity_counter.items()
            )
        ],
        actions_by_type=[
            AuditStatItem(label=label, value=value)
            for label, value in sorted(
                action_counter.items(),
                key=lambda item: item[1],
                reverse=True,
            )
        ],
        status_breakdown=[
            AuditStatItem(label=label, value=value)
            for label, value in sorted(
                status_counter.items()
            )
        ],
    )


@router.get(
    "/live",
    response_model=LiveDashboardResponse,
)
def get_live_dashboard(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    logs = (
        get_audit_query(db, current_user)
        .order_by(AuditLog.created_at.asc())
        .all()
    )

    latest_scan = get_latest_scan_snapshot(
        db,
        user_id=current_user.id,
        is_admin=current_user.is_admin,
    )

    scan_response = None

    if latest_scan:
        scan_response = LiveScanResponse(
            region=latest_scan.region,
            results=latest_scan.results,
            total_findings=latest_scan.total_findings,
            scanned_at=latest_scan.created_at,
        )

    return LiveDashboardResponse(
        last_updated=datetime.now(timezone.utc),
        scan=scan_response,
        audit_stats=_build_audit_stats(logs),
    )
