#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Run as root (sudo)." >&2
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
source "$REPO_ROOT/deploy/runtime.sh"

check_deployment_paths
id "$SERVICE_USER" >/dev/null 2>&1 || fail "The $SERVICE_USER service account is missing. Run the installer first."
[[ -r "$ENV_FILE" ]] || fail "The production environment file is missing. Run the installer first."
stage_release
stop_existing_service
prepare_runtime
configure_service
publish_release
systemctl start "$SERVICE" || fail "Could not start $SERVICE. See journalctl -u $SERVICE."
systemctl --no-pager --full status "$SERVICE"
