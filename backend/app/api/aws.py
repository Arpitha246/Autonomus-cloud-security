from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_user
from app.database.database import get_db
from app.aws.scanner import run_aws_scan
from app.models.user import User
from app.schemas.dashboard import LiveScanResponse
from app.services.audit_service import create_audit_log
from app.services.scan_service import (
    get_latest_scan_snapshot,
    save_scan_snapshot,
)


router = APIRouter(
    prefix="/aws",
    tags=["AWS Security"],
)

DEFAULT_REGION = "ap-south-1"


@router.get("/scan")
def scan_aws(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    try:
        result = run_aws_scan(DEFAULT_REGION)

        save_scan_snapshot(
            db=db,
            user_id=current_user.id,
            region=DEFAULT_REGION,
            results=result,
        )

        create_audit_log(
            db=db,
            user_id=current_user.id,
            action="AWS_SCAN",
            status="SUCCESS",
            details=(
                "Demo AWS scan completed (mock data)"
                if result.get("scan_mode") == "mock"
                else "AWS security scan completed"
            ),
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


@router.get(
    "/scan/latest",
    response_model=LiveScanResponse,
)
def get_latest_scan(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    latest_scan = get_latest_scan_snapshot(
        db,
        user_id=current_user.id,
        is_admin=current_user.is_admin,
    )

    if not latest_scan:
        raise HTTPException(
            status_code=404,
            detail="No scan results available yet",
        )

    return LiveScanResponse(
        region=latest_scan.region,
        results=latest_scan.results,
        total_findings=latest_scan.total_findings,
        scanned_at=latest_scan.created_at,
    )
