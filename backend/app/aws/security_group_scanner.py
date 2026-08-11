from app.aws.client import get_aws_client
from app.schemas.security import SecurityFinding


def get_security_groups(region: str):
    ec2 = get_aws_client("ec2", region)

    response = ec2.describe_security_groups()

    return response.get("SecurityGroups", [])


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

        for ip_range in permission.get(
            "IpRanges",
            []
        ):
            if ip_range.get("CidrIp") == "0.0.0.0/0":
                findings.append(
                    SecurityFinding(
                        resource_type="Security Group",
                        resource_name=group_name,
                        issue=(
                            f"Port {from_port}-{to_port} "
                            "is open to the internet"
                        ),
                        risk="HIGH",
                        remediation_available=True,
                    ).model_dump()
                )

    return findings