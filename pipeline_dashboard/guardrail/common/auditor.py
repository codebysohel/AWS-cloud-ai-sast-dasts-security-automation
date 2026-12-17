"""
common/auditor.py
=================
SHARED audit backbone for the Zero-Trust Guardrail framework.

This module is the merge point for the two source projects:
  * IAM Permission Boundary Guardrail  (Identity pillar)
  * Secure S3 Encryptor                (Data pillar)

Both pillars now write to ONE DynamoDB audit table through this single
function, so identity events and data events share a single pane of glass.

It is a generalisation of the original `auditor.py` from the IAM guardrail:
  * `roleName`  ->  generic `resourceName` (+ `resourceType`)
  * new `pillar` attribute: "IDENTITY" | "DATA"
The original keyword `role_name` is still accepted for backward compatibility.
"""

import logging
import os
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

logging.getLogger().setLevel(logging.INFO)
logger = logging.getLogger(__name__)

AUDIT_TABLE_NAME = os.environ.get("AUDIT_TABLE_NAME")
TTL_SECONDS = 365 * 24 * 60 * 60  # retain audit records for one year

_dynamodb = boto3.resource("dynamodb")


def write_audit_record(
    *,
    account_id,
    resource_name=None,
    resource_type,          # "IAM_ROLE" | "S3_BUCKET"
    pillar,                 # "IDENTITY" | "DATA"
    principal,
    event_name,
    region,
    action_taken,
    status,
    detail="",
    role_name=None,         # backward-compat alias for resource_name
):
    """Write one enforcement record to the shared DynamoDB audit table.

    A failed audit write is logged but never raised, so an audit problem
    cannot block enforcement in either pillar.
    """
    resource_name = resource_name or role_name or "unknown"
    now = datetime.now(timezone.utc)
    item = {
        "accountId": account_id,
        "timestamp": now.isoformat(),
        "pillar": pillar,
        "resourceType": resource_type,
        "resourceName": resource_name,
        # keep the legacy attribute so existing identity dashboards keep working
        "roleName": resource_name,
        "principal": principal,
        "eventName": event_name,
        "region": region,
        "actionTaken": action_taken,
        "status": status,
        "detail": detail,
        "ttl": int(now.timestamp()) + TTL_SECONDS,
    }
    try:
        table = _dynamodb.Table(AUDIT_TABLE_NAME)
        table.put_item(Item=item)
        logger.info(
            "Audit [%s] %s %s - %s (%s)",
            pillar, resource_type, resource_name, action_taken, status,
        )
    except ClientError as e:
        logger.error("Failed to write audit record: %s", str(e))
    return None
