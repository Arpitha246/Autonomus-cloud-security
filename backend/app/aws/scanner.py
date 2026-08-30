from app.aws.client import get_aws_client
from app.aws.mock_scanner import get_mock_scan_results
from app.core.config import settings
from app.aws.s3_scanner import (
    get_s3_buckets,
    check_bucket_public_access,
)
from app.aws.iam_scanner import (
    get_iam_users,
    check_iam_user_policies,
    create_iam_mfa_finding,
    create_iam_access_key_findings,
)
from app.aws.ec2_scanner import (
    get_ec2_instances,
    check_ec2_instances,
)
from app.aws.security_group_scanner import (
    get_security_groups,
    check_security_group_rules,
)


def aws_credentials_configured() -> bool:
    return bool(
        settings.aws_access_key_id
        and settings.aws_secret_access_key
    )


def run_aws_scan(region: str):
    if not aws_credentials_configured():
        return get_mock_scan_results()

    results = {
        "s3": [],
        "iam": [],
        "ec2": [],
        "security_groups": [],
    }

    # S3
    s3 = get_aws_client("s3", region)
    s3_buckets = get_s3_buckets(region)

    for bucket in s3_buckets:
        bucket_name = bucket["Name"]

        finding = check_bucket_public_access(
            s3,
            bucket_name,
        )

        results["s3"].append(finding)

    # IAM
    iam = get_aws_client("iam", region)
    iam_users = get_iam_users(region)

    for user in iam_users:
        user_name = user["UserName"]

        findings = check_iam_user_policies(
            iam,
            user_name,
        )

        results["iam"].extend(findings)

        mfa_finding = create_iam_mfa_finding(
            iam,
            user_name,
        )

        if mfa_finding:
            results["iam"].append(
                mfa_finding
            )

        access_key_findings = create_iam_access_key_findings(
            iam,
            user_name,
        )

        results["iam"].extend(
            access_key_findings
        )

    # Security Groups
    security_groups = get_security_groups(
        region
    )

    for security_group in security_groups:
        findings = check_security_group_rules(
            security_group
        )

        results["security_groups"].extend(
            findings
        )

    # EC2
    ec2_instances = get_ec2_instances(
        region
    )

    results["ec2"] = check_ec2_instances(
        ec2_instances,
        security_groups,
    )

    results["scan_mode"] = "live"
    results["message"] = "Live AWS scan completed"

    return results
