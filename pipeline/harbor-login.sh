#!/usr/bin/env bash
set -Eeuo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run with sudo bash harbor-login.sh'; exit 1; }
CREDS=/opt/harbor-local/secrets/ci-robot.json
USER_NAME=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["name"])' "$CREDS")
python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["secret"])' "$CREDS" | docker login 192.168.81.132 -u "$USER_NAME" --password-stdin
