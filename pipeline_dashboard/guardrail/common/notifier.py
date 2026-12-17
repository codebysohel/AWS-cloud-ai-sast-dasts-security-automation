"""
common/notifier.py
==================
SHARED Microsoft Teams notification backbone for both guardrail pillars.

Generalised from the IAM guardrail's original `notifier.py`:
  * accepts a `pillar` ("IDENTITY" | "DATA") and a generic resource,
  * adds data-plane action types to the severity map,
  * reads the webhook URL name from the TEAMS_WEBHOOK_PARAM SSM parameter
    (same mechanism as the original), with WithDecryption=True.

Any failure is logged and swallowed so a notification problem never blocks
enforcement.
"""

import json
import logging
import os
import urllib.request

import boto3

logging.getLogger().setLevel(logging.INFO)
logger = logging.getLogger(__name__)

TEAMS_WEBHOOK_PARAM = os.environ.get("TEAMS_WEBHOOK_PARAM")
_ssm = boto3.client("ssm")

# action_taken -> (adaptive-card colour, emoji)
_SEVERITY = {
    # identity pillar
    "ROLE_DELETED":       ("attention", "\U0001F534"),  # red
    "BOUNDARY_ATTACHED":  ("warning",   "\U0001F7E1"),  # yellow
    # data pillar
    "ENCRYPTION_ENFORCED":("warning",   "\U0001F7E1"),
    "POLICY_REHARDENED":  ("warning",   "\U0001F7E1"),
    "PUBLIC_ACCESS_BLOCKED":("warning", "\U0001F7E1"),
    "ENFORCE_FAILED":     ("attention", "\U0001F534"),
}
_DEFAULT_SEVERITY = ("good", "✅")  # green check for SKIPPED / COMPLIANT


def _get_webhook_url():
    resp = _ssm.get_parameter(Name=TEAMS_WEBHOOK_PARAM, WithDecryption=True)
    return resp["Parameter"]["Value"]


def _build_adaptive_card(*, pillar, account_id, resource_name, resource_type,
                         principal, event_name, region, action_taken, status):
    colour, emoji = _SEVERITY.get(action_taken, _DEFAULT_SEVERITY)
    title = f"{emoji} Zero-Trust Guardrail [{pillar}] - {action_taken}"
    facts = [
        {"title": "Account ID",  "value": account_id},
        {"title": "Pillar",      "value": pillar},
        {"title": "Resource",    "value": f"{resource_type}: {resource_name}"},
        {"title": "Triggered By","value": principal},
        {"title": "Event",       "value": event_name},
        {"title": "Region",      "value": region},
        {"title": "Action",      "value": action_taken},
        {"title": "Status",      "value": status},
    ]
    card = {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": [
                    {"type": "TextBlock", "text": title, "weight": "Bolder",
                     "size": "Medium", "color": colour},
                    {"type": "FactSet", "facts": facts},
                ],
            },
        }],
    }
    return card


def _post_to_teams(url, card):
    data = json.dumps(card).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 (trusted webhook)
        logger.info("Teams notification status: %s", resp.status)


def send_teams_notification(*, pillar, account_id, resource_name, resource_type,
                            principal, event_name, region, action_taken, status):
    """Post one Adaptive Card alert to the shared Teams channel."""
    try:
        url = _get_webhook_url()
        card = _build_adaptive_card(
            pillar=pillar, account_id=account_id, resource_name=resource_name,
            resource_type=resource_type, principal=principal,
            event_name=event_name, region=region,
            action_taken=action_taken, status=status,
        )
        _post_to_teams(url, card)
    except Exception as e:  # noqa: BLE001 - never block enforcement on a notify error
        logger.error("Teams notification failed: %s", str(e))
    return None
