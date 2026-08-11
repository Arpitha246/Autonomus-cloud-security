from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_user
from app.database.database import get_db
from app.services.remediation_service import remediate_s3_bucket


router = APIRouter(
    prefix="/remediation",
    tags=["Remediation"],
)


@router.post("/s3/{bucket_name}")
def remediate_s3(
    bucket_name: str,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    return remediate_s3_bucket(
        db=db,
        user_id=current_user.id,
        bucket_name=bucket_name,
        region="ap-south-1",
    )