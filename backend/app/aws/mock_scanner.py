from app.schemas.security import SecurityFinding


def get_mock_scan_results() -> dict:
    s3 = [
        SecurityFinding(
            resource_type="S3 Bucket",
            resource_name="company-backups-prod",
            issue="Bucket does not have full public access block enabled",
            risk="HIGH",
            ml_risk="CRITICAL",
            remediation_available=True,
        ),
        SecurityFinding(
            resource_type="S3 Bucket",
            resource_name="marketing-assets",
            issue="Bucket policy allows public read access",
            risk="CRITICAL",
            ml_risk="CRITICAL",
            remediation_available=True,
        ),
    ]

    iam = [
        SecurityFinding(
            resource_type="IAM User",
            resource_name="legacy-deploy-bot",
            issue="IAM access key AKIAEXAMPLE123 is 420 days old",
            risk="HIGH",
            ml_risk="HIGH",
            remediation_available=True,
        ),
        SecurityFinding(
            resource_type="IAM User",
            resource_name="contractor-temp",
            issue="User does not have MFA enabled",
            risk="MEDIUM",
            ml_risk="MEDIUM",
            remediation_available=False,
        ),
    ]

    ec2 = [
        SecurityFinding(
            resource_type="EC2 Instance",
            resource_name="i-0a1b2c3d4e5f67890",
            issue="Instance has public IP address assigned",
            risk="MEDIUM",
            ml_risk="HIGH",
            remediation_available=False,
        ),
    ]

    security_groups = [
        SecurityFinding(
            resource_type="Security Group",
            resource_name="web-servers-sg",
            resource_id="sg-0a1b2c3d4e5f67890",
            issue="Security group allows SSH (22) from 0.0.0.0/0",
            risk="CRITICAL",
            ml_risk="CRITICAL",
            remediation_available=True,
            from_port=22,
            to_port=22,
            protocol="tcp",
        ),
        SecurityFinding(
            resource_type="Security Group",
            resource_name="app-tier-sg",
            resource_id="sg-0987654321fedcba0",
            issue="Security group allows HTTP (80) from 0.0.0.0/0",
            risk="LOW",
            ml_risk="MEDIUM",
            remediation_available=True,
            from_port=80,
            to_port=80,
            protocol="tcp",
        ),
    ]

    return {
        "s3": s3,
        "iam": iam,
        "ec2": ec2,
        "security_groups": security_groups,
        "scan_mode": "mock",
        "message": (
            "Demo scan data — add AWS credentials to "
            "backend/.env for live scanning."
        ),
    }
