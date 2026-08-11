from app.aws.client import get_aws_client
from app.schemas.security import SecurityFinding


def get_ec2_instances(region: str):
    ec2 = get_aws_client("ec2", region)

    response = ec2.describe_instances()

    instances = []

    for reservation in response.get("Reservations", []):
        instances.extend(
            reservation.get("Instances", [])
        )

    return instances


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

        if state == "running":
            findings.append(
                SecurityFinding(
                    resource_type="EC2 Instance",
                    resource_name=instance_id,
                    issue=None,
                    risk="LOW",
                    remediation_available=False,
                ).model_dump()
            )

    return findings