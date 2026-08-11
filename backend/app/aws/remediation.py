def remediate_s3_public_access(s3, bucket_name: str):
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
        "status": "success",
        "response": response,
    }