from app.aws.client import get_aws_client
from app.schemas.security import SecurityFinding


def get_iam_users(region: str):
    iam = get_aws_client("iam", region)

    response = iam.list_users()

    return response.get("Users", [])


def check_iam_user_policies(iam, user_name: str):
    response = iam.list_attached_user_policies(
        UserName=user_name
    )

    policies = response.get("AttachedPolicies", [])

    findings = []

    for policy in policies:
        policy_name = policy.get("PolicyName", "")

        if policy_name == "AdministratorAccess":
            findings.append(
                SecurityFinding(
                    resource_type="IAM User",
                    resource_name=user_name,
                    issue="AdministratorAccess policy attached",
                    risk="CRITICAL",
                    remediation_available=True,
                ).model_dump()
            )

        elif policy_name == "PowerUserAccess":
            findings.append(
                SecurityFinding(
                    resource_type="IAM User",
                    resource_name=user_name,
                    issue="PowerUserAccess policy attached",
                    risk="HIGH",
                    remediation_available=False,
                ).model_dump()
            )

    return findings