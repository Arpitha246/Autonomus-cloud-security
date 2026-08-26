from app.aws.client import get_aws_client


def remediate_s3_public_access(
    bucket_name: str,
    region: str,
):
    s3 = get_aws_client("s3", region)

    response = s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )

    return {
        "bucket": bucket_name,
        "action": "Enabled S3 public access block",
        "status": "SUCCESS",
    }


def remediate_security_group_rule(
    group_id: str,
    from_port: int,
    to_port: int,
    protocol: str,
    region: str,
):
    ec2 = get_aws_client("ec2", region)

    response = ec2.describe_security_groups(
        GroupIds=[group_id]
    )

    security_groups = response.get(
        "SecurityGroups",
        []
    )

    if not security_groups:
        raise ValueError(
            f"Security group {group_id} was not found"
        )

    security_group = security_groups[0]

    matching_rule = None

    for permission in security_group.get(
        "IpPermissions",
        []
    ):
        if (
            permission.get("IpProtocol") != protocol
            or permission.get("FromPort") != from_port
            or permission.get("ToPort") != to_port
        ):
            continue

        for ip_range in permission.get(
            "IpRanges",
            []
        ):
            if ip_range.get("CidrIp") == "0.0.0.0/0":
                matching_rule = permission
                break

        if matching_rule:
            break

    if not matching_rule:
        raise ValueError(
            "The requested internet-open security "
            "group rule was not found"
        )

    ec2.revoke_security_group_ingress(
        GroupId=group_id,
        IpPermissions=[
            {
                "IpProtocol": protocol,
                "FromPort": from_port,
                "ToPort": to_port,
                "IpRanges": [
                    {
                        "CidrIp": "0.0.0.0/0",
                    }
                ],
            }
        ],
    )

    return {
        "security_group": group_id,
        "action": (
            f"Revoked internet access for "
            f"port {from_port}-{to_port}"
        ),
        "status": "SUCCESS",
    }
def remediate_iam_access_key(
    user_name: str,
    access_key_id: str,
    region: str,
):
    iam = get_aws_client("iam", region)

    response = iam.list_access_keys(
        UserName=user_name
    )

    matching_key = None

    for key in response.get(
        "AccessKeyMetadata",
        []
    ):
        if (
            key.get("AccessKeyId")
            == access_key_id
        ):
            matching_key = key
            break

    if not matching_key:
        raise ValueError(
            f"Access key {access_key_id} "
            f"was not found for user {user_name}"
        )

    if matching_key.get("Status") != "Active":
        raise ValueError(
            f"Access key {access_key_id} "
            "is not active"
        )

    iam.update_access_key(
        UserName=user_name,
        AccessKeyId=access_key_id,
        Status="Inactive",
    )

    return {
        "user": user_name,
        "access_key": access_key_id,
        "action": "Deactivated IAM access key",
        "status": "SUCCESS",
    }
