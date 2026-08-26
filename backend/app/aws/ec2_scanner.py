from app.aws.client import get_aws_client
from app.schemas.security import SecurityFinding
from app.ml.predictor import predict_risk


def get_ec2_instances(region: str):
    ec2 = get_aws_client("ec2", region)

    response = ec2.describe_instances()

    instances = []

    for reservation in response.get(
        "Reservations",
        []
    ):
        instances.extend(
            reservation.get("Instances", [])
        )

    return instances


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


def analyze_security_group_exposure(
    security_group: dict,
):
    internet_open = False
    sensitive_port = False

    for permission in security_group.get(
        "IpPermissions",
        [],
    ):
        internet_range = any(
            ip_range.get("CidrIp") == "0.0.0.0/0"
            for ip_range in permission.get(
                "IpRanges",
                [],
            )
        )

        if not internet_range:
            continue

        internet_open = True

        protocol = permission.get(
            "IpProtocol",
            "",
        )

        from_port = permission.get("FromPort")
        to_port = permission.get("ToPort")

        # Protocol -1 means all traffic.
        if protocol == "-1":
            sensitive_port = True
            continue

        if from_port is None or to_port is None:
            continue

        if (
            from_port <= 22 <= to_port
            or from_port <= 23 <= to_port
            or from_port <= 3389 <= to_port
        ):
            sensitive_port = True

    return internet_open, sensitive_port


def check_ec2_instances(
    instances: list,
    security_groups: list,
):
    findings = []

    security_group_map = {
        group.get("GroupId"): group
        for group in security_groups
    }

    for instance in instances:
        instance_id = instance.get(
            "InstanceId",
            "Unknown",
        )

        state = instance.get(
            "State",
            {},
        ).get("Name")

        if state != "running":
            continue

        public_ip = instance.get(
            "PublicIpAddress"
        )

        attached_groups = instance.get(
            "SecurityGroups",
            [],
        )

        internet_open = False
        sensitive_port = False

        for attached_group in attached_groups:
            group_id = attached_group.get(
                "GroupId"
            )

            security_group = security_group_map.get(
                group_id
            )

            if not security_group:
                continue

            group_internet_open, group_sensitive_port = (
                analyze_security_group_exposure(
                    security_group
                )
            )

            if group_internet_open:
                internet_open = True

            if group_sensitive_port:
                sensitive_port = True

        rule_risk = "LOW"
        issue = None
        remediation_available = False
        issue_category = 0

        if public_ip and sensitive_port:
            rule_risk = "HIGH"
            issue = (
                "EC2 instance has a public IP and "
                "a sensitive port exposed to the internet"
            )
            issue_category = 2

        elif public_ip and internet_open:
            rule_risk = "HIGH"
            issue = (
                "EC2 instance has a public IP and "
                "its security group allows internet access"
            )
            issue_category = 2

        elif sensitive_port:
            rule_risk = "MEDIUM"
            issue = (
                "Attached security group exposes "
                "a sensitive port to the internet"
            )
            issue_category = 2

        elif public_ip:
            rule_risk = "MEDIUM"
            issue = (
                "EC2 instance has a public IP address"
            )
            issue_category = 1

        ml_risk = predict_risk(
            resource_type="EC2 Instance",
            public_access=int(
                internet_open
            ),
            internet_exposed=int(
                bool(public_ip)
            ),
            privileged_policy=0,
            sensitive_port=int(
                sensitive_port
            ),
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
                resource_type="EC2 Instance",
                resource_name=instance_id,
                issue=issue,
                risk=final_risk,
                ml_risk=ml_risk,
                remediation_available=remediation_available,
            ).model_dump()
        )

    return findings