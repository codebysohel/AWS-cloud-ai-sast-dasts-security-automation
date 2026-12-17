"""
data_guardrail/handler.py
=========================
Data pillar Lambda entry point -- the core of the merge.

Where the identity guardrail self-heals IAM roles, this self-heals S3 data
protection. Triggered by EventBridge when CloudTrail records:
    CreateBucket            -> ensure SSE-KMS + policy + public-access-block
    DeleteBucketEncryption  -> re-apply SSE-KMS (someone removed encryption)
    PutBucketPolicy         -> re-harden if the deny-non-TLS/non-KMS Sids were dropped
    PutBucketAcl            -> re-block public access

It reuses the Secure S3 Encryptor's enforcement logic (data_guardrail.aws_ops)
and the SHARED audit + notify backbone (common.*), tagged pillar="DATA".
Outcomes mirror the identity pillar: ENFORCED actions, or SKIPPED/COMPLIANT.
"""

import logging
import os
import traceback

import boto3

from common import auditor, notifier
from common.identity import extract_principal, is_allowlisted
from data_guardrail import aws_ops

logging.getLogger().setLevel(logging.INFO)
logger = logging.getLogger(__name__)

ENVIRONMENT = os.environ.get("ENVIRONMENT", "dev")
DATA_KMS_KEY_ARN = os.environ.get("DATA_KMS_KEY_ARN")
ALLOWLIST_BUCKET_PREFIXES = os.environ.get(
    "ALLOWLIST_BUCKET_PREFIXES",
    "cf-templates-,aws-cloudtrail-logs-,iam-guardrail-",
).split(",")

# a global (us-east-1) client is only used to resolve a bucket's home region
_s3_global = boto3.client("s3", region_name="us-east-1")


def _extract_bucket_name(params):
    return (params or {}).get("bucketName")


def _enforce(s3, bucket, event_name):
    """Bring one bucket into the required data-protection state.
    Returns (action_taken, status, detail)."""
    actions = []

    # 1. default SSE-KMS encryption
    if not aws_ops.has_kms_encryption(s3, bucket):
        aws_ops.apply_bucket_encryption(s3, bucket, DATA_KMS_KEY_ARN)
        actions.append("encryption")

    # 2. hardened bucket policy (deny non-TLS + deny non-KMS uploads)
    if not aws_ops.policy_is_hardened(s3, bucket):
        aws_ops.apply_bucket_policy(s3, bucket)
        actions.append("policy")

    # 3. block public access (always assert on these events)
    aws_ops.apply_public_access_block(s3, bucket)

    if not actions:
        return "SKIPPED", "COMPLIANT", "Bucket already compliant."
    if actions == ["policy"] or (actions and "encryption" not in actions):
        return "POLICY_REHARDENED", "ENFORCED", f"Re-hardened: {', '.join(actions)}."
    return "ENCRYPTION_ENFORCED", "ENFORCED", f"Applied: {', '.join(actions)}."


def lambda_handler(event, context):
    try:
        detail = event.get("detail", {})
        event_name = detail.get("eventName", "unknown")
        region = detail.get("awsRegion", "unknown")
        account_id = detail.get("recipientAccountId") or event.get("account", "unknown")
        params = detail.get("requestParameters", {})
        principal = extract_principal(detail.get("userIdentity", {}))

        bucket = _extract_bucket_name(params)
        if not bucket:
            return _response(200, "No bucket name in event; skipped.")

        if is_allowlisted(bucket, ALLOWLIST_BUCKET_PREFIXES):
            _audit(account_id, bucket, principal, event_name, region,
                   "SKIPPED", "ALLOWLISTED")
            return _response(200, f"{bucket} allowlisted; skipped.")

        # use a client pinned to the bucket's own region (SSE-KMS requires it)
        bucket_region = aws_ops.get_bucket_region(_s3_global, bucket)
        s3 = boto3.client("s3", region_name=bucket_region)

        try:
            action_taken, status, info = _enforce(s3, bucket, event_name)
        except Exception as e:  # noqa: BLE001 - record the failure, alert, re-raise
            _audit(account_id, bucket, principal, event_name, bucket_region,
                   "ENFORCE_FAILED", str(e))
            notifier.send_teams_notification(
                pillar="DATA", account_id=account_id, resource_name=bucket,
                resource_type="S3_BUCKET", principal=principal,
                event_name=event_name, region=bucket_region,
                action_taken="ENFORCE_FAILED", status=str(e),
            )
            raise

        _audit(account_id, bucket, principal, event_name, bucket_region,
               action_taken, status, info)
        notifier.send_teams_notification(
            pillar="DATA", account_id=account_id, resource_name=bucket,
            resource_type="S3_BUCKET", principal=principal, event_name=event_name,
            region=bucket_region, action_taken=action_taken, status=status,
        )
        return _response(200, f"{bucket}: {action_taken} ({status})")

    except Exception as e:  # noqa: BLE001 - re-raise so the CloudWatch alarm fires
        logger.error("Unhandled error: %s\n%s", str(e), traceback.format_exc())
        raise


def _audit(account_id, bucket, principal, event_name, region, action, status, detail=""):
    auditor.write_audit_record(
        account_id=account_id, resource_name=bucket, resource_type="S3_BUCKET",
        pillar="DATA", principal=principal, event_name=event_name,
        region=region, action_taken=action, status=status, detail=detail,
    )


def _response(code, msg):
    return {"statusCode": code, "body": msg}
