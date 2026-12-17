"""
identity_guardrail/enforcer.py
==============================
Identity pillar enforcement: attach a permission boundary to a newly created
IAM role; if attachment fails, delete the role so it cannot operate without
governance.

This is the original IAM-guardrail enforcer, unchanged in behaviour. The only
integration change is that destructive deletion is now gated behind the
DELETE_ON_FAILURE environment flag (default "false") so a transient IAM API
error cannot silently destroy a working role -- a hardening recommendation that
came out of the merge review.
"""

import logging
import os

import boto3
from botocore.exceptions import ClientError

logging.getLogger().setLevel(logging.INFO)
logger = logging.getLogger(__name__)

BOUNDARY_POLICY_ARN = os.environ.get("BOUNDARY_POLICY_ARN")
DELETE_ON_FAILURE = os.environ.get("DELETE_ON_FAILURE", "false").lower() == "true"

iam = boto3.client("iam")


def enforce_boundary(role_name, account_id=None, event_name=None):
    """Ensure `role_name` carries the permission boundary.

    Returns (action_taken, status).
    """
    try:
        role = iam.get_role(RoleName=role_name)["Role"]
        current = role.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
        if current == BOUNDARY_POLICY_ARN:
            return "SKIPPED", "BOUNDARY_ALREADY_PRESENT"

        iam.put_role_permissions_boundary(
            RoleName=role_name,
            PermissionsBoundary=BOUNDARY_POLICY_ARN,
        )
        return "BOUNDARY_ATTACHED", "ENFORCED"

    except ClientError as e:
        code = e.response["Error"].get("Code", "")
        if code == "NoSuchEntityException":
            return "SKIPPED", "ROLE_NOT_FOUND"
        logger.error("Boundary attach failed for %s: %s", role_name, str(e))
        if DELETE_ON_FAILURE:
            return _delete_role(role_name)
        return "ENFORCE_FAILED", f"BOUNDARY_ATTACH_ERROR:{code}"


def _delete_role(role_name):
    """Detach managed policies then delete the role."""
    try:
        attached = iam.list_attached_role_policies(RoleName=role_name)
        for p in attached.get("AttachedPolicies", []):
            iam.detach_role_policy(RoleName=role_name, PolicyArn=p["PolicyArn"])
        iam.delete_role(RoleName=role_name)
        return "ROLE_DELETED", "DELETED_AFTER_BOUNDARY_FAILURE"
    except ClientError as e:
        logger.error("Role delete failed for %s: %s", role_name, str(e))
        return "ROLE_DELETE_FAILED", str(e)
