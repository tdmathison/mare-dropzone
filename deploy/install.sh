#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage:
  sudo ./deploy/install.sh --hostname HOSTNAME --cert CERT_FILE --key KEY_FILE

Example:
  sudo ./deploy/install.sh \
    --hostname dropzone.example.com \
    --cert /etc/ssl/certs/dropzone.crt \
    --key /etc/ssl/private/dropzone.key

The certificate and key are referenced in place; they are not copied.
USAGE
}

HOSTNAME=""
CERT=""
KEY=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --hostname) HOSTNAME="${2:-}"; shift 2 ;;
        --cert) CERT="${2:-}"; shift 2 ;;
        --key) KEY="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    echo "Run this installer as root (sudo)." >&2
    exit 1
fi
if [[ -z "$HOSTNAME" || -z "$CERT" || -z "$KEY" ]]; then
    usage >&2
    exit 2
fi
if [[ ! "$HOSTNAME" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]]; then
    echo "DropZone deployment: enter a valid DNS hostname." >&2
    exit 2
fi
if [[ ! -r "$CERT" ]]; then
    echo "Certificate is not readable: $CERT" >&2
    exit 1
fi
if [[ ! -r "$KEY" ]]; then
    echo "Certificate key is not readable: $KEY" >&2
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
source "$REPO_ROOT/deploy/runtime.sh"
check_deployment_paths

apt-get update
apt-get install -y python3-full python3-venv nginx

if ! id dropzone >/dev/null 2>&1; then
    useradd --system --home-dir /opt/dropzone --shell /usr/sbin/nologin --user-group dropzone
fi

stage_release

install -d -o root -g dropzone -m 0750 /etc/dropzone
install -d -o dropzone -g dropzone -m 0750 /var/lib/dropzone
install -d -o dropzone -g dropzone -m 0750 /srv/dropzone/files
install -d -o dropzone -g dropzone -m 0750 /srv/dropzone/tmp
install -d -o dropzone -g dropzone -m 0750 /var/log/dropzone

if ! path_exists "$ENV_FILE"; then
    SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
    (
        umask 077
        sed \
            -e "s|REPLACE-WITH-A-LONG-RANDOM-SECRET|$SECRET|" \
            -e "s|dropzone.example.com|$HOSTNAME|" \
            "$REPO_ROOT/deploy/dropzone.env.example" > "$ENV_FILE"
    )
    chown root:dropzone "$ENV_FILE"
    chmod 0640 "$ENV_FILE"
else
    echo "Keeping existing /etc/dropzone/dropzone.env"
fi

[[ -f "$ENV_FILE" && -r "$ENV_FILE" ]] || fail "Cannot read the production environment file at $ENV_FILE."

NGINX_SITE=/etc/nginx/sites-available/dropzone
NGINX_ENABLED=/etc/nginx/sites-enabled/dropzone
if ! path_exists "$NGINX_ENABLED"; then
    if ! path_exists "$NGINX_SITE"; then
        # Render replacements literally and quote file paths for Nginx.
        python3 - "$REPO_ROOT/deploy/nginx-dropzone.conf" "$NGINX_SITE" "$HOSTNAME" "$CERT" "$KEY" <<'PYTHON'
import json
import re
import sys
from pathlib import Path

template, output, hostname, cert, key = sys.argv[1:]
conf = Path(template).read_text()
replacements = {
    "__DROPZONE_HOSTNAME__": hostname,
    "__DROPZONE_CERTIFICATE__": json.dumps(str(Path(cert).absolute()), ensure_ascii=False),
    "__DROPZONE_CERTIFICATE_KEY__": json.dumps(str(Path(key).absolute()), ensure_ascii=False),
}
with Path(output).open("x") as destination:
    destination.write(re.sub(r"__DROPZONE_[A-Z_]+__", lambda match: replacements[match[0]], conf))
PYTHON
    fi
    ln -s -- "$NGINX_SITE" "$NGINX_ENABLED"
else
    echo "Keeping the existing enabled DropZone Nginx site."
fi
nginx -t || fail "Nginx configuration validation failed. Correct the errors above and rerun."

stop_existing_service
prepare_runtime
configure_service
publish_release
systemctl enable --now "$SERVICE" || fail "Could not start $SERVICE. See journalctl -u $SERVICE."
systemctl enable --now nginx
systemctl reload nginx

cat <<EOF2

MARE DropZone v1.1 installed.

Application:  /opt/dropzone
Config:       /etc/dropzone/dropzone.env
Database:     /var/lib/dropzone/dropzone.db
Samples:      /srv/dropzone/files
Service:      dropzone.service
URL:          https://$HOSTNAME/

Create the first local administrator with:
  sudo -u dropzone env DROPZONE_ENV_FILE=/etc/dropzone/dropzone.env /opt/dropzone/.venv/bin/python -m app.cli create-user --username USERNAME

Run that command from /opt/dropzone so Python can import the application:
  cd /opt/dropzone

Verify with:
  systemctl status dropzone --no-pager
  curl -fsS https://$HOSTNAME/api/v1/health
EOF2
