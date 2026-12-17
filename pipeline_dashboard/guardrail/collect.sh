#!/bin/bash
set -euo pipefail
cd /usr/local/lib/secure-encryption-guardrail
py=/opt/harbor-push-trigger/aws-venv/bin/python
"$py" identify.py | "$py" notify.py | "$py" auditor.py ingest
"$py" auditor.py publish
