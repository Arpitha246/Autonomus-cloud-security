from sqlalchemy.orm import Session

from app.aws.remediation import remediate_s3_public_access
from app.services.audit_service import create_audit_log


def remediate_s3_bucket(
    db: Session,
    user_id: int,
    bucket_name: str,
    region: str,
):
    try:
        result = remediate_s3_public_access(
            bucket_name=bucket_name,
            region=region,
        )

        create_audit_log(
            db=db,
            user_id=user_id,
            action="S3_REMEDIATION",
            status="SUCCESS",
            resource_type="S3 Bucket",
            resource_name=bucket_name,
            details="Enabled S3 public access block",
        )

        return result

    except Exception as e:
        create_audit_log(
            db=db,
            user_id=user_id,
            action="S3_REMEDIATION",
            status="FAILED",
            resource_type="S3 Bucket",
            resource_name=bucket_name,
            details=str(e),
        )

        raise