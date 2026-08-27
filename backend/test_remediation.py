from unittest.mock import MagicMock, patch

from app.aws.remediation import (
    remediate_s3_public_access,
    remediate_iam_access_key,
    remediate_security_group_rule,
)


@patch("app.aws.remediation.get_aws_client")
def test_s3_remediation(mock_client):
    s3 = MagicMock()
    mock_client.return_value = s3

    result = remediate_s3_public_access(
        "test-bucket",
        "ap-south-1",
    )

    s3.put_public_access_block.assert_called_once()

    assert result["status"] == "SUCCESS"
    assert result["bucket"] == "test-bucket"


@patch("app.aws.remediation.get_aws_client")
def test_iam_access_key_remediation(mock_client):
    iam = MagicMock()
    mock_client.return_value = iam

    iam.list_access_keys.return_value = {
        "AccessKeyMetadata": [
            {
                "AccessKeyId": "AKIA-TEST-123",
                "Status": "Active",
            }
        ]
    }

    result = remediate_iam_access_key(
        "test-user",
        "AKIA-TEST-123",
        "ap-south-1",
    )

    iam.update_access_key.assert_called_once()

    assert result["status"] == "SUCCESS"
    assert result["user"] == "test-user"


@patch("app.aws.remediation.get_aws_client")
def test_security_group_remediation(mock_client):
    ec2 = MagicMock()
    mock_client.return_value = ec2

    ec2.describe_security_groups.return_value = {
        "SecurityGroups": [
            {
                "GroupId": "sg-test123",
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [
                            {"CidrIp": "0.0.0.0/0"}
                        ],
                    }
                ],
            }
        ]
    }

    result = remediate_security_group_rule(
        "sg-test123",
        22,
        22,
        "tcp",
        "ap-south-1",
    )

    ec2.revoke_security_group_ingress.assert_called_once()

    assert result["status"] == "SUCCESS"
    assert result["security_group"] == "sg-test123"
