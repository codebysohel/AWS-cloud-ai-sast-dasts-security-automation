"""
data_guardrail/aws_ops.py
=========================
Data pillar enforcement primitives.

This is the Secure S3 Encryptor's encryption logic, refactored for an
event-driven Lambda. The important change vs. the original operator tool:
there is NO per-request credential session any more -- the Lambda uses its
own execution role, so every function takes a boto3 client instead of a
(session, region) pair. The actual encryption / policy / public-access
semantics are identical to the original Secure S3 Encryptor.
"""

import json
import logging

from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


def get_bucket_region(s3_global, bucket):
    """Resolve a bucket's region using a global (us-east-1) S3 client."""
    loc = s3_global.get_bucket_location(Bucket=bucket).get("LocationConstraint")
    if loc in (None, ""):
        return "us-east-1"
    if loc == "EU":
        return "eu-west-1"
    return loc


def has_kms_encryption(s3, bucket):
    """True if the bucket's default encryption is SSE-KMS."""
    try:
        enc = s3.get_bucket_encryption(Bucket=bucket)
        rule = enc["ServerSideEncryptionConfiguration"]["Rules"][0]
        algo = rule["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
        return algo == "aws:kms"
    except ClientError as e:
        code = e.response["Error"].get("Code", "")
        if code == "ServerSideEncryptionConfigurationNotFoundError":
            return False
        raise


def apply_bucket_encryption(s3, bucket, key_arn):
    """Apply default SSE-KMS with the shared data-plane CMK (identical config
    to the Secure S3 Encryptor)."""
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [{
                "ApplyServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "aws:kms",
                    "KMSMasterKeyID": key_arn,
                },
                "BucketKeyEnabled": True,
            }]
        },
    )


def apply_public_access_block(s3, bucket):
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )


def hardened_bucket_policy(bucket):
    """The same deny-non-TLS + deny-non-KMS policy the Secure S3 Encryptor
    applied, returned as a dict."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny", "Principal": "*", "Action": "s3:*",
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
            {
                "Sid": "DenyUnEncryptedObjectUploads",
                "Effect": "Deny", "Principal": "*", "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{bucket}/*",
                "Condition": {
                    "StringNotEquals": {"s3:x-amz-server-side-encryption": "aws:kms"}
                },
            },
        ],
    }


def policy_is_hardened(s3, bucket):
    """True if the live bucket policy still contains both guardrail Sids."""
    try:
        doc = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
        sids = {s.get("Sid") for s in doc.get("Statement", [])}
        return {"DenyInsecureTransport", "DenyUnEncryptedObjectUploads"} <= sids
    except ClientError as e:
        if e.response["Error"].get("Code", "") == "NoSuchBucketPolicy":
            return False
        raise


def apply_bucket_policy(s3, bucket):
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(hardened_bucket_policy(bucket)))
