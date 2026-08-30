from collections import Counter
from datetime import timezone

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_user
from app.database.database import get_db
from app.models.audit_log import AuditLog
from app.models.user import User
from app.schemas.audit_log import (
    AuditLogResponse,
    AuditStatItem,
    AuditStatsResponse,
)
from app.services.audit_service import get_audit_query


router = APIRouter(
    prefix="/audit",
    tags=["Audit Logs"],
)


@router.get(
    "/logs",
    response_model=list[AuditLogResponse],
)
def get_audit_logs(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return (
        get_audit_query(db, current_user)
        .order_by(AuditLog.created_at.desc())
        .all()
    )


@router.get(
    "/stats",
    response_model=AuditStatsResponse,
)
def get_audit_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    logs = (
        get_audit_query(db, current_user)
        .order_by(AuditLog.created_at.asc())
        .all()
    )

    activity_counter = Counter()
    action_counter = Counter()
    status_counter = Counter()

    for log in logs:
        created_at = log.created_at

        if created_at.tzinfo is None:
            created_at = created_at.replace(
                tzinfo=timezone.utc
            )

        day_label = created_at.strftime("%Y-%m-%d")
        activity_counter[day_label] += 1
        action_counter[log.action] += 1
        status_counter[log.status] += 1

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
