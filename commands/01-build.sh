#!/usr/bin/env bash
set -euo pipefail
source_dir=$1
image=$2
if [[ ${3:-} == demo ]]; then
  runuser -u hck -- python3 "$(dirname "$0")/theme.py" edit "$source_dir"
fi
set -x
docker run --rm --network none -v "$source_dir:/repo:ro" ghcr.io/gitleaks/gitleaks:v8.30.1 dir /repo --no-banner --redact
docker run --rm --network none -v "$source_dir:/workspace:ro" secure-encryption-tools:local bandit -l app.py aws_ops.py wsgi.py
docker run --rm -v "$source_dir:/workspace:ro" secure-encryption-tools:local pip-audit -r requirements.lock --strict
docker build -t "$image" "$source_dir"
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,noexec,size=64m -e PYTHONPATH=/app -v "$source_dir/tests.py:/test.py:ro" --entrypoint python "$image" /test.py

