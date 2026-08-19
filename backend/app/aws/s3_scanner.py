from botocore.exceptions import ClientError
from app.schemas.security import SecurityFinding
from app.aws.client import get_aws_client
from app.ml.predictor import predict_risk


def get_s3_buckets(region: str):
    s3 = get_aws_client("s3", region)

    response = s3.list_buckets()

    return response.get("Buckets", [])


def get_final_risk(rule_risk: str, ml_risk: str):
    risk_order = {
        "LOW": 0,
        "MEDIUM": 1,
        "HIGH": 2,
        "CRITICAL": 3,
    }

    if risk_order.get(ml_risk, 0) > risk_order.get(rule_risk, 0):
        return ml_risk

    return rule_risk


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
            rule_risk = "LOW"
            issue = None
            remediation_available = False
            public_access = 0
            issue_category = 0

        else:
            rule_risk = "HIGH"
            issue = "Public access may be enabled"
            remediation_available = True
            public_access = 1
            issue_category = 2

        ml_risk = predict_risk(
            resource_type="S3 Bucket",
            public_access=public_access,
            internet_exposed=public_access,
            privileged_policy=0,
            sensitive_port=0,
            remediation_available=int(
                remediation_available
            ),
            issue_category=issue_category,
        )

        final_risk = get_final_risk(
            rule_risk,
            ml_risk,
        )

        return SecurityFinding(
            resource_type="S3 Bucket",
            resource_name=bucket_name,
            issue=issue,
            risk=final_risk,
            ml_risk=ml_risk,
            remediation_available=remediation_available,
        ).model_dump()
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
            raise

        rule_risk = "HIGH"

        ml_risk = predict_risk(
            resource_type="S3 Bucket",
            public_access=1,
            internet_exposed=1,
            privileged_policy=0,
            sensitive_port=0,
            remediation_available=1,
            issue_category=2,
        )

        final_risk = get_final_risk(
            rule_risk,
            ml_risk,
        )

        return SecurityFinding(
            resource_type="S3 Bucket",
            resource_name=bucket_name,
            issue="Public access block is not configured",
            risk=final_risk,
            ml_risk=ml_risk,
            remediation_available=True,
        ).model_dump()