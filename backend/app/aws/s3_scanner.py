from app.schemas.security import SecurityFinding
from app.aws.client import get_aws_client


def get_s3_buckets(region: str):
    s3 = get_aws_client("s3", region)

    response = s3.list_buckets()

    return response.get("Buckets", [])


def check_bucket_public_access(s3, bucket_name: str):
    try:
        response = s3.get_public_access_block(
            Bucket=bucket_name
        )

        config = response.get(
            "PublicAccessBlockConfiguration",
            {}
        )

        if all(config.values()):
            return SecurityFinding(
                resource_type="S3 Bucket",
                resource_name=bucket_name,
                issue=None,
                risk="LOW",
                remediation_available=False,
            ).model_dump()

        return SecurityFinding(
            resource_type="S3 Bucket",
            resource_name=bucket_name,
            issue="Public access may be enabled",
            risk="HIGH",
            remediation_available=True,
        ).model_dump()

    except s3.exceptions.NoSuchPublicAccessBlockConfiguration:
        return SecurityFinding(
            resource_type="S3 Bucket",
            resource_name=bucket_name,
            issue="Public access block is not configured",
            risk="HIGH",
            remediation_available=True,
        ).model_dump()