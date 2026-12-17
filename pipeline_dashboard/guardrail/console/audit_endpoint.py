"""
console/audit_endpoint.py
=========================
Integration glue that turns the Secure S3 Encryptor's Flask app into the
UNIFIED operator console for both pillars.

Fold this into the existing backend/app.py from the Secure S3 Encryptor:

    from console.audit_endpoint import audit_bp
    app.register_blueprint(audit_bp)

It adds two read-only endpoints backed by the SHARED DynamoDB audit table, so
one UI shows IAM-role boundary events (IDENTITY) and S3 encryption events
(DATA) side by side. The existing /api/apply, /api/verify and /api/upload
endpoints are unchanged and now serve as the "manual enforce / verify" path
that complements the automatic, event-driven Lambdas.
"""

import os

import boto3
from boto3.dynamodb.conditions import Key
from flask import Blueprint, jsonify, request

audit_bp = Blueprint("audit", __name__)

AUDIT_TABLE_NAME = os.environ.get("AUDIT_TABLE_NAME", "iam-guardrail-audit-dev")
_table = boto3.resource("dynamodb").Table(AUDIT_TABLE_NAME)


@audit_bp.get("/api/audit")
def list_audit():
    """Recent enforcement events across both pillars.
    Optional ?pillar=IDENTITY|DATA filters via the pillar-timestamp GSI.
    """
    pillar = (request.args.get("pillar") or "").upper().strip()
    limit = min(int(request.args.get("limit", 50)), 200)
    try:
        if pillar in ("IDENTITY", "DATA"):
            resp = _table.query(
                IndexName="pillar-timestamp-index",
                KeyConditionExpression=Key("pillar").eq(pillar),
                ScanIndexForward=False,   # newest first
                Limit=limit,
            )
        else:
            resp = _table.scan(Limit=limit)
        items = sorted(resp.get("Items", []),
                       key=lambda x: x.get("timestamp", ""), reverse=True)
        return jsonify({"success": True, "count": len(items), "events": items})
    except Exception as e:  # noqa: BLE001
        return jsonify({"success": False, "message": str(e)}), 400


@audit_bp.get("/api/audit/summary")
def audit_summary():
    """Counts by pillar and action for the console's stat tiles."""
    try:
        resp = _table.scan(ProjectionExpression="pillar, actionTaken")
        by_pillar, by_action = {}, {}
        for it in resp.get("Items", []):
            by_pillar[it.get("pillar", "?")] = by_pillar.get(it.get("pillar", "?"), 0) + 1
            by_action[it.get("actionTaken", "?")] = by_action.get(it.get("actionTaken", "?"), 0) + 1
        return jsonify({"success": True, "byPillar": by_pillar, "byAction": by_action})
    except Exception as e:  # noqa: BLE001
        return jsonify({"success": False, "message": str(e)}), 400
