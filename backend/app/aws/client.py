import boto3

from app.core.config import settings


def get_aws_client(service_name: str, region: str):
    return boto3.client(
        service_name,
        region_name=region,
        aws_access_key_id=settings.aws_access_key_id,
        aws_secret_access_key=settings.aws_secret_access_key,
    )