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