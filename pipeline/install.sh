#!/usr/bin/env bash
set -Eeuo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run as root'; exit 1; }
DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
install -d -m 700 /opt/harbor-push-trigger
install -m 700 "$DIR/poll.py" /opt/harbor-push-trigger/poll.py
install -m 644 "$DIR/harbor-push-trigger.service" /etc/systemd/system/harbor-push-trigger.service
install -m 644 "$DIR/harbor-push-trigger.timer" /etc/systemd/system/harbor-push-trigger.timer
python3 -m py_compile /opt/harbor-push-trigger/poll.py
systemctl daemon-reload
python3 /opt/harbor-push-trigger/poll.py
systemctl enable --now harbor-push-trigger.timer
systemctl status harbor-push-trigger.timer --no-pager
