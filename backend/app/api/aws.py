from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_user
from app.database.database import get_db
from app.aws.scanner import run_aws_scan
from app.services.audit_service import create_audit_log


router = APIRouter(
    prefix="/aws",
    tags=["AWS Security"],
)


@router.get("/scan")
def scan_aws(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    try:
        result = run_aws_scan("ap-south-1")

        create_audit_log(
            db=db,
            user_id=current_user.id,
            action="AWS_SCAN",
            status="SUCCESS",
            details="AWS security scan completed",
        )

        return result

    except Exception as e:
        create_audit_log(
            db=db,
            user_id=current_user.id,
            action="AWS_SCAN",
            status="FAILED",
            details=str(e),
        )

        raise HTTPException(
            status_code=500,
            detail=f"AWS scan failed: {str(e)}",
        )