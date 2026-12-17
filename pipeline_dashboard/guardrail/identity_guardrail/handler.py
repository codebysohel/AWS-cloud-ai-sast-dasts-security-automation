"""
identity_guardrail/handler.py
=============================
Identity pillar Lambda entry point. Triggered by EventBridge when CloudTrail
records CreateRole / AttachRolePolicy / PutRolePolicy.

Integration change vs. the original standalone handler: audit + notification
now go through the SHARED common.auditor / common.notifier backbone, tagged
pillar="IDENTITY", so identity and data events land in one audit table and one
Teams channel. Principal and allowlist logic moved to common.identity.
"""

import logging
import os
import traceback

from common import auditor, notifier
from common.identity import extract_principal, is_allowlisted
from identity_guardrail.enforcer import enforce_boundary

logging.getLogger().setLevel(logging.INFO)
logger = logging.getLogger(__name__)

ENVIRONMENT = os.environ.get("ENVIRONMENT", "dev")
ALLOWLIST_PREFIXES = os.environ.get(
    "ALLOWLIST_PREFIXES",
    "iam-guardrail-,AWSServiceRole,OrganizationAccountAccessRole",
).split(",")


def _extract_role_name(params):
    return (params or {}).get("roleName")


def lambda_handler(event, context):
    try:
        detail = event.get("detail", {})
        event_name = detail.get("eventName", "unknown")
        region = detail.get("awsRegion", "unknown")
        account_id = detail.get("recipientAccountId") or event.get("account", "unknown")
        params = detail.get("requestParameters", {})
        principal = extract_principal(detail.get("userIdentity", {}))

        role_name = _extract_role_name(params)
        if not role_name:
            return _response(200, "No role name in event; skipped.")

        if is_allowlisted(role_name, ALLOWLIST_PREFIXES):
            _audit(account_id, role_name, principal, event_name, region,
                   "SKIPPED", "ALLOWLISTED")
            return _response(200, f"{role_name} allowlisted; skipped.")

        action_taken, status = enforce_boundary(role_name, account_id, event_name)

        _audit(account_id, role_name, principal, event_name, region,
               action_taken, status)
        notifier.send_teams_notification(
            pillar="IDENTITY", account_id=account_id, resource_name=role_name,
            resource_type="IAM_ROLE", principal=principal, event_name=event_name,
            region=region, action_taken=action_taken, status=status,
        )
        return _response(200, f"{role_name}: {action_taken} ({status})")

    except Exception as e:  # noqa: BLE001 - re-raise so Lambda marks failure + alarm fires
        logger.error("Unhandled error: %s\n%s", str(e), traceback.format_exc())
        raise


def _audit(account_id, role_name, principal, event_name, region, action, status):
    auditor.write_audit_record(
        account_id=account_id, resource_name=role_name, resource_type="IAM_ROLE",
        pillar="IDENTITY", principal=principal, event_name=event_name,
        region=region, action_taken=action, status=status,
    )


def _response(code, msg):
    return {"statusCode": code, "body": msg}
