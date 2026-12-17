"""
common/identity.py
==================
Shared helpers for resolving the calling principal from a CloudTrail record
and for allowlist matching. Extracted from the IAM guardrail's original
handler so BOTH pillars resolve "who did this" identically.
"""


def extract_principal(user_identity):
    """Return a human-readable principal from a CloudTrail userIdentity block.

    Handles IAM users, assumed roles, federated users and root. Root is
    flagged as critical because it should never be performing these actions.
    """
    if not user_identity:
        return "unknown"
    itype = user_identity.get("type")
    if itype == "IAMUser":
        return user_identity.get("userName", "unknown-user")
    if itype == "AssumedRole":
        arn = user_identity.get("arn", "")
        return arn.split("/")[-1] if "/" in arn else arn or "assumed-role"
    if itype == "FederatedUser":
        return user_identity.get("arn", "federated-user")
    if itype == "Root":
        return "ROOT (critical)"
    return user_identity.get("arn", itype or "unknown")


def is_allowlisted(resource_name, prefixes):
    """True if resource_name starts with any allowlisted prefix."""
    if not resource_name:
        return False
    return any(resource_name.startswith(p.strip())
               for p in prefixes if p.strip())
