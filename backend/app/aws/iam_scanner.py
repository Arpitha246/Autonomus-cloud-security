from datetime import datetime, timezone

from app.aws.client import get_aws_client
from app.schemas.security import SecurityFinding
from app.ml.predictor import predict_risk


def get_iam_users(region: str):
    iam = get_aws_client("iam", region)

    response = iam.list_users()

    return response.get("Users", [])


def check_iam_user_mfa(
    iam,
    user_name: str,
):
    response = iam.list_mfa_devices(
        UserName=user_name
    )

    return len(
        response.get("MFADevices", [])
    ) > 0


def get_final_risk(
    rule_risk: str,
    ml_risk: str,
):
    risk_order = {
        "LOW": 0,
        "MEDIUM": 1,
        "HIGH": 2,
        "CRITICAL": 3,
    }

    if risk_order.get(ml_risk, 0) > risk_order.get(
        rule_risk,
        0,
    ):
        return ml_risk

    return rule_risk


def create_iam_mfa_finding(
    iam,
    user_name: str,
):
    mfa_enabled = check_iam_user_mfa(
        iam,
        user_name,
    )

    if mfa_enabled:
        return None

    rule_risk = "HIGH"
    issue = "MFA is not enabled for IAM user"

    ml_risk = predict_risk(
        resource_type="IAM User",
        public_access=0,
        internet_exposed=0,
        privileged_policy=0,
        sensitive_port=0,
        remediation_available=0,
        issue_category=2,
    )

    final_risk = get_final_risk(
        rule_risk,
        ml_risk,
    )

    return SecurityFinding(
        resource_type="IAM User",
        resource_name=user_name,
        issue=issue,
        risk=final_risk,
        ml_risk=ml_risk,
        remediation_available=False,
    ).model_dump()


def create_iam_access_key_findings(
    iam,
    user_name: str,
    max_age_days: int = 90,
):
    response = iam.list_access_keys(
        UserName=user_name
    )

    findings = []

    for key in response.get(
        "AccessKeyMetadata",
        []
    ):
        if key.get("Status") != "Active":
            continue

        create_date = key.get("CreateDate")

        if not create_date:
            continue

        age_days = (
            datetime.now(timezone.utc)
            - create_date
        ).days

        if age_days < max_age_days:
            continue

        access_key_id = key.get(
            "AccessKeyId",
            "Unknown",
        )

        issue = (
            f"Active IAM access key "
            f"{access_key_id} is "
            f"{age_days} days old"
        )

        rule_risk = "HIGH"

        ml_risk = predict_risk(
            resource_type="IAM User",
            public_access=0,
            internet_exposed=0,
            privileged_policy=0,
            sensitive_port=0,
            remediation_available=1,
            issue_category=2,
        )

        final_risk = get_final_risk(
            rule_risk,
            ml_risk,
        )

        findings.append(
            SecurityFinding(
                resource_type="IAM User",
                resource_name=user_name,
                issue=issue,
                risk=final_risk,
                ml_risk=ml_risk,
                remediation_available=True,
            ).model_dump()
        )

    return findings


def check_iam_user_policies(
    iam,
    user_name: str,
):
    response = iam.list_attached_user_policies(
        UserName=user_name
    )

    policies = response.get(
        "AttachedPolicies",
        []
    )

    findings = []

    for policy in policies:
        policy_name = policy.get(
            "PolicyName",
            "",
        )

        if policy_name == "AdministratorAccess":
            rule_risk = "CRITICAL"
            issue = (
                "AdministratorAccess policy attached"
            )
            remediation_available = False
            privileged_policy = 1
            issue_category = 3

        elif policy_name == "PowerUserAccess":
            rule_risk = "HIGH"
            issue = (
                "PowerUserAccess policy attached"
            )
            remediation_available = False
            privileged_policy = 1
            issue_category = 2

        else:
            continue

        ml_risk = predict_risk(
            resource_type="IAM User",
            public_access=0,
            internet_exposed=(
                1
                if policy_name == "AdministratorAccess"
                else 0
            ),
            privileged_policy=privileged_policy,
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

        findings.append(
            SecurityFinding(
                resource_type="IAM User",
                resource_name=user_name,
                issue=issue,
                risk=final_risk,
                ml_risk=ml_risk,
                remediation_available=(
                    remediation_available
                ),
            ).model_dump()
        )

    return findings