#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")"

echo 'Pipeline Control Center — checking prerequisites'
for tool in python3 docker aws; do
  if command -v "$tool" >/dev/null 2>&1; then
    printf '  [OK] %s: %s\n' "$tool" "$(command -v "$tool")"
  else
    printf '  [MISSING] %s (live pipeline stages need it)\n' "$tool"
  fi
done
command -v python3 >/dev/null || { echo 'Install Python 3 before starting.'; exit 1; }
command -v sudo >/dev/null || { echo 'Install sudo or start the backend as root.'; exit 1; }
if [[ ! -x .venv/bin/python ]]; then
  echo 'Creating .venv in this project...'
  python3 -m venv .venv || { echo 'Python venv is missing; install the matching python3-venv package.'; exit 1; }
fi
if ! .venv/bin/python -c 'import fastapi, uvicorn' >/dev/null 2>&1; then
  echo 'Installing FastAPI and Uvicorn (internet access may be needed)...'
  .venv/bin/python -m pip install 'fastapi==0.115.12' 'uvicorn==0.33.0'
fi
echo 'Administrator access is needed for Docker and the existing protected pipeline status.'
sudo -v
port="${DASHBOARD_PORT:-8080}"
if ! python3 - "$port" <<'PY'
import socket, sys
with socket.socket() as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try: s.bind(('127.0.0.1', int(sys.argv[1])))
    except OSError: sys.exit(1)
PY
then
  if [[ -n "${DASHBOARD_PORT:-}" ]]; then
    echo "Port $port is in use. Set DASHBOARD_PORT to a free port."; exit 1
  fi
  echo 'Port 8080 is already used by the existing application; trying 8082.'
  port=8082
  python3 - "$port" <<'PY' || { echo 'Port 8082 is also in use. Set DASHBOARD_PORT to a free port.'; exit 1; }
import socket, sys
with socket.socket() as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try: s.bind(('127.0.0.1', int(sys.argv[1])))
    except OSError: sys.exit(1)
PY
fi
url="http://localhost:$port"
echo "Dashboard: $url"
echo 'Starts in dry-run mode. Press Ctrl+C to stop the server.'
if command -v xdg-open >/dev/null && [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
  ( sleep 2; xdg-open "$url" >/dev/null 2>&1 || true ) &
else
  echo 'No local graphical browser detected; open the URL through an SSH tunnel.'
fi
exec sudo env DASHBOARD_PORT="$port" "$PWD/.venv/bin/python" "$PWD/pipeline_dashboard/backend.py"
