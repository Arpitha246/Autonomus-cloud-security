import boto3


def get_aws_client(service_name: str, region: str):
    """
    Create a boto3 client for an AWS service.
    """
    return boto3.client(
        service_name,
        region_name=region
    )