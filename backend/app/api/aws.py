from fastapi import APIRouter, Depends, HTTPException

from app.core.dependencies import get_current_user
from app.aws.scanner import run_aws_scan


router = APIRouter(
    prefix="/aws",
    tags=["AWS Security"],
)


@router.get("/scan")
def scan_aws(
    current_user=Depends(get_current_user),
):
    try:
        return run_aws_scan("ap-south-1")

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"AWS scan failed: {str(e)}",
        )