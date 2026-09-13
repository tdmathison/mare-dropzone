# Production Deployment

This document describes the supplied Ubuntu 26.04 LTS production layout for MARE DropZone v1.1.0.

## Architecture

```text
Client
  |
  | HTTPS :443
  v
NGINX
  |
  | HTTP 127.0.0.1:8000
  v
Uvicorn / FastAPI
  |               |
  |               +-- /var/lib/dropzone/dropzone.db
  |
  +-- /srv/dropzone/files
  +-- /srv/dropzone/tmp
```

Uvicorn is intentionally not exposed to the network.

## Required packages

The installer installs:

```bash
python3-full
python3-venv
nginx
```

A valid TLS certificate and key must already exist.

## Automated install

From the repository root:

```bash
sudo ./deploy/install.sh \
  --hostname dropzone.example.com \
  --cert /etc/ssl/certs/dropzone.crt \
  --key /etc/ssl/private/dropzone.key
```

The installer:

1. Creates a non-login `dropzone` service account.
2. Copies application code to `/opt/dropzone`.
3. Creates `/opt/dropzone/.venv` and installs Python dependencies.
4. Generates `/etc/dropzone/dropzone.env` on first install.
5. Creates persistent database/sample/temp directories.
6. Installs the hardened systemd unit.
7. Installs the NGINX TLS reverse-proxy configuration.
8. Enables and starts DropZone and NGINX.

Existing `/etc/dropzone/dropzone.env` is preserved on subsequent installer runs.

## Create the first user

```bash
cd /opt/dropzone
sudo -u dropzone env DROPZONE_ENV_FILE=/etc/dropzone/dropzone.env \
  /opt/dropzone/.venv/bin/python -m app.cli create-user --username tmathis
```

Passwords must contain at least 12 characters.

## Production configuration

Review:

```text
/etc/dropzone/dropzone.env
```

The supplied production settings use:

```text
DROPZONE_ENVIRONMENT=production
DROPZONE_DATABASE_URL=sqlite:////var/lib/dropzone/dropzone.db
DROPZONE_STORAGE_PATH=/srv/dropzone/files
DROPZONE_SESSION_HTTPS_ONLY=true
DROPZONE_ENABLE_DOCS=false
```

Production startup intentionally fails when:

- the session secret is still the placeholder or is too short;
- secure HTTPS-only session cookies are disabled; or
- `DROPZONE_ALLOWED_HOSTS` contains `*`.

## Large uploads

NGINX is configured with:

```nginx
client_max_body_size 10G;
proxy_request_buffering off;
```

The application also enforces its own configured maximum size.

FastAPI/Starlette may spool multipart file data to a temporary file. The systemd service therefore sets:

```text
TMPDIR=/srv/dropzone/tmp
```

This keeps large temporary uploads on the DropZone storage area rather than the root filesystem's `/tmp`.

Ensure `/srv/dropzone` has enough free space for both the incoming temporary object and the final stored object during ingestion.

## Filesystem hardening

If `/srv/dropzone` is a dedicated filesystem, mount it with:

```text
nodev,nosuid,noexec
```

Example `/etc/fstab` concept:

```text
/dev/mapper/dropzone-data /srv/dropzone ext4 defaults,nodev,nosuid,noexec 0 2
```

Do not blindly apply that example to an existing filesystem. Confirm the actual device and mount layout first.

Permissions installed by the deployment helper are intentionally restrictive:

```text
/etc/dropzone              root:dropzone 0750
/etc/dropzone/dropzone.env root:dropzone 0640
/var/lib/dropzone          dropzone:dropzone 0750
/srv/dropzone/files        dropzone:dropzone 0750
/srv/dropzone/tmp          dropzone:dropzone 0750
```

## SQLite

DropZone configures SQLite with:

- foreign-key enforcement;
- WAL journal mode;
- `synchronous=NORMAL`;
- a 5-second busy timeout.

The design intentionally uses a single Uvicorn worker. This keeps SQLite usage straightforward while still supporting concurrent asynchronous requests.

### Backup

Back up both metadata and file content:

```text
/var/lib/dropzone/dropzone.db
/srv/dropzone/files/
```

For a consistent SQLite backup while the service is running, use SQLite's backup mechanism rather than copying only the main `.db` file while WAL activity may be present. Stopping `dropzone.service` before a filesystem-level backup is the simplest consistent option.

API tokens cannot be reconstructed from the database because only their hashes are stored. Existing tokens continue to work after a normal database restore, but their plaintext values are not recoverable for display.

## Service operations

```bash
sudo systemctl status dropzone
sudo systemctl restart dropzone
sudo journalctl -u dropzone -f
```

Validate NGINX:

```bash
sudo nginx -t
sudo systemctl reload nginx
```

Health check:

```bash
curl -fsS https://dropzone.example.com/api/v1/health
```

Expected result:

```json
{"status":"ok","service":"MARE DropZone","version":"1.1.0"}
```

## Updating application code

After checking out a tested new release on the server:

```bash
sudo ./deploy/update.sh
```

The update script does not modify `/etc/dropzone/dropzone.env`, the SQLite database or stored files.

For future releases that introduce schema changes, follow that release's migration instructions before running the update helper.

## NGINX and TLS

The template redirects HTTP to HTTPS and adds HSTS. Only deploy HSTS when HTTPS is correctly configured for the hostname and intended to remain enabled.

The private key must be readable by NGINX's worker/master configuration according to your organization's certificate-management model. Do not make a private key world-readable.

## Logging

Application stdout/stderr is captured by systemd/journald:

```bash
journalctl -u dropzone
```

The application audit log is separate and stored in SQLite; it is visible through the authenticated web interface.

NGINX access/error logs use the distribution's normal NGINX logging configuration.
