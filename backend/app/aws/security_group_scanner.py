from app.aws.client import get_aws_client
from app.schemas.security import SecurityFinding
from app.ml.predictor import predict_risk


def get_security_groups(region: str):
    ec2 = get_aws_client("ec2", region)

    response = ec2.describe_security_groups()

    return response.get("SecurityGroups", [])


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


def check_security_group_rules(
    security_group: dict,
):
    findings = []

    group_name = security_group.get(
        "GroupName",
        security_group.get("GroupId", "Unknown"),
    )

    for permission in security_group.get(
        "IpPermissions",
        []
    ):
        from_port = permission.get("FromPort")
        to_port = permission.get("ToPort")

        protocol = permission.get(
            "IpProtocol",
            "",
        )

        sensitive_port = 0

        if from_port in {22, 23, 3389} or to_port in {
            22,
            23,
            3389,
        }:
            sensitive_port = 1

        for ip_range in permission.get(
            "IpRanges",
            []
        ):
            if ip_range.get("CidrIp") == "0.0.0.0/0":

                rule_risk = "HIGH"

                issue = (
                    f"Port {from_port}-{to_port} "
                    "is open to the internet"
                )

                ml_risk = predict_risk(
                    resource_type="Security Group",
                    public_access=1,
                    internet_exposed=1,
                    privileged_policy=0,
                    sensitive_port=sensitive_port,
                    remediation_available=1,
                    issue_category=2,
                )

                final_risk = get_final_risk(
                    rule_risk,
                    ml_risk,
                )

                findings.append(
                    SecurityFinding(
                        resource_type="Security Group",
                        resource_name=group_name,
                        issue=issue,
                        risk=final_risk,
                        ml_risk=ml_risk,
                        remediation_available=False,
                    ).model_dump()
                )

    return findings