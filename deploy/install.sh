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
if [[ ! -r "$CERT" ]]; then
    echo "Certificate is not readable: $CERT" >&2
    exit 1
fi
if [[ ! -r "$KEY" ]]; then
    echo "Certificate key is not readable: $KEY" >&2
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

apt-get update
apt-get install -y python3-full python3-venv nginx

if ! id dropzone >/dev/null 2>&1; then
    useradd --system --home-dir /opt/dropzone --shell /usr/sbin/nologin --user-group dropzone
fi

install -d -o root -g root -m 0755 /opt/dropzone
rm -rf /opt/dropzone/app /opt/dropzone/scripts
cp -a "$REPO_ROOT/app" /opt/dropzone/app
cp -a "$REPO_ROOT/scripts" /opt/dropzone/scripts
install -o root -g root -m 0644 "$REPO_ROOT/requirements.txt" /opt/dropzone/requirements.txt

python3 -m venv /opt/dropzone/.venv
/opt/dropzone/.venv/bin/python -m pip install --upgrade pip
/opt/dropzone/.venv/bin/pip install -r /opt/dropzone/requirements.txt
chown -R root:root /opt/dropzone

install -d -o root -g dropzone -m 0750 /etc/dropzone
install -d -o dropzone -g dropzone -m 0750 /var/lib/dropzone
install -d -o dropzone -g dropzone -m 0750 /srv/dropzone/files
install -d -o dropzone -g dropzone -m 0750 /srv/dropzone/tmp
install -d -o dropzone -g dropzone -m 0750 /var/log/dropzone

if [[ ! -f /etc/dropzone/dropzone.env ]]; then
    SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
    sed \
        -e "s|REPLACE-WITH-A-LONG-RANDOM-SECRET|$SECRET|" \
        -e "s|dropzone.example.com|$HOSTNAME|" \
        "$REPO_ROOT/deploy/dropzone.env.example" > /etc/dropzone/dropzone.env
    chown root:dropzone /etc/dropzone/dropzone.env
    chmod 0640 /etc/dropzone/dropzone.env
else
    echo "Keeping existing /etc/dropzone/dropzone.env"
fi

install -o root -g root -m 0644 "$REPO_ROOT/deploy/dropzone.service" /etc/systemd/system/dropzone.service

sed \
    -e "s|__DROPZONE_HOSTNAME__|$HOSTNAME|g" \
    -e "s|__DROPZONE_CERTIFICATE__|$CERT|g" \
    -e "s|__DROPZONE_CERTIFICATE_KEY__|$KEY|g" \
    "$REPO_ROOT/deploy/nginx-dropzone.conf" > /etc/nginx/sites-available/dropzone

ln -sfn /etc/nginx/sites-available/dropzone /etc/nginx/sites-enabled/dropzone
rm -f /etc/nginx/sites-enabled/default

systemctl daemon-reload
nginx -t
systemctl enable --now dropzone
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
