#!/usr/bin/env bash
set -Eeuo pipefail
IMAGE='778655339612.dkr.ecr.ap-south-1.amazonaws.com/secure-encryption-app@__APPROVED_DIGEST__'
REGISTRY='778655339612.dkr.ecr.ap-south-1.amazonaws.com'
BACKUP=''
NEW_CREATED=0
export DOCKER_CONFIG=$(mktemp -d)
chmod 700 "$DOCKER_CONFIG"
cleanup() { rm -rf -- "$DOCKER_CONFIG"; }
rollback() {
  echo 'Deployment failed; restoring previous container if present.'
  if [[ "$NEW_CREATED" == 1 ]]; then docker rm -f secure-encryption-cloud || true; fi
  if [[ -n "$BACKUP" ]]; then docker rename "$BACKUP" secure-encryption-cloud; docker start secure-encryption-cloud; fi
  cleanup
}
trap rollback ERR
aws ecr get-login-password --region ap-south-1 | docker login --username AWS --password-stdin "$REGISTRY" >/dev/null
docker pull "$IMAGE"
if docker container inspect secure-encryption-cloud >/dev/null 2>&1; then
  BACKUP="secure-encryption-previous-$(date -u +%Y%m%d%H%M%S)"
  docker stop secure-encryption-cloud
  docker rename secure-encryption-cloud "$BACKUP"
fi
docker run -d --name secure-encryption-cloud --restart unless-stopped \
  -p 0.0.0.0:8080:8000 --read-only --tmpfs /tmp:rw,nosuid,noexec,size=64m,mode=1777 \
  --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 --memory 512m \
  -e AWS_EC2_METADATA_DISABLED=true "$IMAGE"
NEW_CREATED=1
for attempt in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8080/api/health | grep -q '"status":"ok"'; then break; fi
  sleep 3
done
curl -fsS http://127.0.0.1:8080/api/health | grep -q '"status":"ok"'
[[ $(docker inspect --format '{{.Config.Image}}' secure-encryption-cloud) == "$IMAGE" ]]
echo "Deployment healthy using exact digest: $IMAGE"
[[ -z "$BACKUP" ]] || echo "Previous container retained: $BACKUP"
trap - ERR
cleanup
