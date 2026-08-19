from app.aws.client import get_aws_client
from app.schemas.security import SecurityFinding
from app.ml.predictor import predict_risk


def get_ec2_instances(region: str):
    ec2 = get_aws_client("ec2", region)

    response = ec2.describe_instances()

    instances = []

    for reservation in response.get("Reservations", []):
        instances.extend(
            reservation.get("Instances", [])
        )

    return instances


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


def check_ec2_instances(
    instances: list,
):
    findings = []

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

        public_ip = instance.get("PublicIpAddress")

        security_groups = instance.get(
            "SecurityGroups",
            []
        )

        internet_exposed = 1 if public_ip else 0

        sensitive_port = 0

        rule_risk = "LOW"
        issue = None
        remediation_available = False
        issue_category = 0

        if public_ip:
            rule_risk = "MEDIUM"
            issue = "EC2 instance has a public IP address"
            remediation_available = False
            issue_category = 1

        ml_risk = predict_risk(
            resource_type="EC2 Instance",
            public_access=0,
            internet_exposed=internet_exposed,
            privileged_policy=0,
            sensitive_port=sensitive_port,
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