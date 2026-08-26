from app.services.remediation_service import (
    remediate_s3_bucket,
    remediate_security_group,
    remediate_iam_access_key_service,
)
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_user
from app.database.database import get_db
from app.services.remediation_service import (
    remediate_s3_bucket,
    remediate_security_group,
)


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


@router.post("/security-group/{group_id}")
def remediate_security_group_rule(
    group_id: str,
    from_port: int,
    to_port: int,
    protocol: str = "tcp",
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    return remediate_security_group(
        db=db,
        user_id=current_user.id,
        group_id=group_id,
        from_port=from_port,
        to_port=to_port,
        protocol=protocol,
        region="ap-south-1",
    )
@router.post("/iam/access-key/{user_name}/{access_key_id}")
def remediate_iam_access_key(
    user_name: str,
    access_key_id: str,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    return remediate_iam_access_key_service(
        db=db,
        user_id=current_user.id,
        user_name=user_name,
        access_key_id=access_key_id,
        region="ap-south-1",
    )