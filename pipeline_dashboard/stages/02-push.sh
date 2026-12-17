#!/usr/bin/env bash
set -euo pipefail
if [[ ${3:-} == demo ]]; then
  runuser -u hck -- python3 "$(dirname "$0")/theme.py" sync "$1"
fi
export DOCKER_CONFIG
DOCKER_CONFIG=$(mktemp -d)
trap 'rm -rf -- "$DOCKER_CONFIG"' EXIT
robot=/opt/harbor-local/secrets/ci-robot.json
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$robot" "$1"; }
field secret | docker login 192.168.81.132 -u "$(field name)" --password-stdin >/dev/null
echo "docker push $2"
docker push "$2"

