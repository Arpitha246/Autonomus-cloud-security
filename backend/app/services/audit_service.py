from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog
from app.models.user import User


def get_audit_query(db: Session, current_user: User):
    query = db.query(AuditLog)

    if not current_user.is_admin:
        query = query.filter(
            (AuditLog.user_id == current_user.id)
            | (AuditLog.user_id.is_(None))
        )

    return query


def create_audit_log(
    db: Session,
    action: str,
    status: str,
    user_id: int | None = None,
    resource_type: str | None = None,
    resource_name: str | None = None,
    details: str | None = None,
):
    audit_log = AuditLog(
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_name=resource_name,
        status=status,
        details=details,
    )

    db.add(audit_log)
    db.commit()
    db.refresh(audit_log)

    return audit_log