#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Run as root (sudo)." >&2
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

systemctl stop dropzone
rm -rf /opt/dropzone/app /opt/dropzone/scripts
cp -a "$REPO_ROOT/app" /opt/dropzone/app
cp -a "$REPO_ROOT/scripts" /opt/dropzone/scripts
install -o root -g root -m 0644 "$REPO_ROOT/requirements.txt" /opt/dropzone/requirements.txt
/opt/dropzone/.venv/bin/pip install -r /opt/dropzone/requirements.txt
chown -R root:root /opt/dropzone
systemctl start dropzone
systemctl --no-pager --full status dropzone
