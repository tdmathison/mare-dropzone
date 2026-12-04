# MARE DropZone

MARE DropZone is a lightweight, self-hosted file-transfer and paste service designed for safely exchanging potentially untrusted files and text through a web interface, REST API, and command-line client.

It is intentionally standalone. DropZone focuses on upload, storage, retrieval, access control, auditing, and API access without requiring an external analysis platform.

## Preview
<p align="center">
  <img src="docs/images/file_upload1.png"
       alt="MARE DropZone File Upload"
       width="850">
</p>

<p align="center">
  <strong><a href="docs/SCREENSHOTS.md">View additional screenshots →</a></strong>
</p>

## Features
### Files
- Anonymous file upload with randomized, non-enumerable download links
- Optional AES-256 password-protected ZIP wrapping, enabled by default
- Configurable archive password (default: `infected`)
- MD5, SHA-1, and SHA-256 calculated from the **original uploaded file** before archive wrapping
- Search and lookup by filename, UUID, MD5, SHA-1, or SHA-256
- Authenticated file inventory, detail, download, and delete workflows
- Copy-to-clipboard buttons for generated download links

### Upload modes

**Upload File** is the default and sends a local file to DropZone. When an
administrator enables acquisition under **Settings → Features** and grants access, **Download from
VirusTotal** accepts a hexadecimal MD5, SHA-1 or SHA-256. DropZone downloads
and verifies the original bytes, applies the current upload protection policy,
and shows its normal upload result and download link. The status page updates
while the job is queued or running. Administrators can separately permit
anonymous browser acquisition and set its rolling quota limits.

See the [administrator setup](docs/DEPLOYMENT.md#virustotal-acquisition)
and the [acquisition API](docs/API.md#acquire-a-file-from-virustotal) for
configuration, permissions, and programmatic status polling.

### Sandbox

Settings → Features supports system-wide JoeSandbox configuration, encrypted
credentials, and a read-only connection test. Authorized users and API clients
can browse analysis records and discovered environments and create explicitly
authorized local requests. When anonymous requests are enabled, users can
track requests for their own uploads by saving the private File Details Link.
The upload result and file details use the same request dialog. The Sandbox
Dashboard shows the request and its processing state. Live submission requires
an approved processor, and this release ships without one. Cancellation is
unimplemented. See [deployment setup](docs/DEPLOYMENT.md#joesandbox-foundation)
and the [sandbox API](docs/API.md#sandbox-foundation).

### Pastes
- Pastebin-style text sharing
- Rendered and raw URLs
- Syntax/type labels
- Authenticated paste inventory, search, detail, and deletion
- Copy-to-clipboard buttons for normal and raw links

### Authentication and authorization
- Local Argon2id password authentication
- Administrator-managed user accounts
- Random 12-character temporary passwords for new/reset accounts
- Forced password change after temporary-password login
- Self-service password changes with current-password verification
- Role-based access control (RBAC)
- Built-in **Administrator** and **User** roles
- Custom roles with selectable access to Dashboard, Files, Pastes, Upload, API, Audit, Users, and Roles

### REST API
- Stable `/api/v1` namespace
- Scoped bearer tokens
- SHA-256 token digests stored instead of plaintext API tokens
- Token revocation and last-used tracking
- File upload/list/search/lookup/download/delete
- Paste create/list/read/raw/delete
- Public health endpoint

### Audit and security
- Audit trail for important web and API actions
- CSRF protection for browser form actions
- Application-generated storage filenames
- Forced attachment downloads with `nosniff`
- Production configuration validation
- NGINX reverse-proxy and systemd deployment assets

## Supported platform
The supplied production deployment targets:

- Ubuntu 26.04 LTS
- Python 3.14+
- FastAPI / Uvicorn
- NGINX
- SQLAlchemy / SQLite
- Filesystem-backed file storage

Other Linux distributions may work but are not covered by the supplied installer.

## Repository layout
```text
app/                    FastAPI application
  static/               CSS and JavaScript
  templates/            Jinja2 templates
deploy/                 systemd, NGINX, install/update helpers
docs/                   deployment and API documentation
scripts/dz.py           DropZone reference CLI client
tests/                  smoke/regression tests
.github/workflows/      GitHub Actions CI
```

## Development setup
```bash
sudo apt update
sudo apt install -y python3-full python3-venv

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
```

Generate a development session secret:
```bash
python -c 'import secrets; print(secrets.token_urlsafe(48))'
```

Put the generated value in `.env`, then initialize the application:
```bash
mkdir -p data/database data/files
python -m app.cli create-user --username admin
```

The command creates the initial Administrator account with a temporary password and requires a password change at first login.

Run the development server:
```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

DropZone loads `.env` beside the application checkout, independent of the launch
directory. `DROPZONE_ENV_FILE` can select another file. Process variables take
precedence, including explicitly empty values. Restart the server after editing
the environment or dotenv file. When setting up feature encryption for the first
time, generate a base64 encoding of 32 random bytes:

```bash
python -c 'import secrets; print(secrets.token_urlsafe(32))'
```

Set the output as `DROPZONE_FEATURE_ENCRYPTION_KEY` in `.env`. Keep the original
key if you already have encrypted credentials.


Open:
- `http://<host>:8000/`
- `http://<host>:8000/login`
- `http://<host>:8000/docs`

## Production installation
The supplied installer expects an existing TLS certificate and private key:
```bash
sudo ./deploy/install.sh \
  --hostname dropzone.example.com \
  --cert /etc/ssl/certs/dropzone.crt \
  --key /etc/ssl/private/dropzone.key
```

Production layout:
```text
/opt/dropzone/                   application + Python virtual environment
/etc/dropzone/dropzone.env       production configuration
/var/lib/dropzone/dropzone.db    SQLite metadata
/srv/dropzone/files/             uploaded files
/srv/dropzone/tmp/               multipart upload spool area
/var/log/dropzone/               reserved application log directory
```

Uvicorn binds only to `127.0.0.1:8000`; NGINX terminates HTTPS and proxies requests to the application.

After installation, create the initial Administrator:
```bash
cd /opt/dropzone
sudo -u dropzone env DROPZONE_ENV_FILE=/etc/dropzone/dropzone.env \
  /opt/dropzone/.venv/bin/python -m app.cli create-user --username admin
```

See [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) before production use.<br/>
See [`docs/INSTALL_GUIDE.md`](docs/INSTALL_GUIDE.md) for the full installation guide.

## Upload protection
Password-protected ZIP storage is enabled by default. The default archive password is `infected` and can be changed by an Administrator under Settings.

When enabled, DropZone:
1. receives the original upload;
2. calculates MD5, SHA-1, and SHA-256 from those original bytes;
3. places the original file into an AES-256 encrypted ZIP;
4. stores the ZIP on disk.

If `sample.exe` is uploaded, its displayed hashes identify `sample.exe`, while the downloaded object is `sample.exe.zip`. DropZone intentionally does not attempt to determine whether an uploaded ZIP, 7z, tarball, or other archive is already encrypted; archive protection applies uniformly when enabled.

## Roles
Two roles are created automatically:

- **Administrator** — access to all authenticated features; protected from modification/deletion.
- **User** — Dashboard, Files, Pastes, and Upload by default.

Administrators can create custom roles and select access to Dashboard, Files, Pastes, Upload, API, Audit, Users, and Roles. Account Settings remains available to every authenticated user so users can manage their own password.

## User management
Administrators can:
- create users;
- assign roles;
- enable or disable accounts;
- delete accounts;
- reset passwords;
- view account creation and last-login timestamps.

New accounts and administrator-initiated password resets generate a random 12-character temporary password. The user must replace it after logging in. Authenticated users can change their own password by supplying their current password and the new password twice.

## API scopes
| Scope | Permission |
| --- | --- |
| `files:read` | List, inspect, and download files |
| `files:write` | Upload files |
| `files:delete` | Delete files |
| `pastes:read` | List, inspect, and retrieve pastes |
| `pastes:write` | Create pastes |
| `pastes:delete` | Delete pastes |

Use least privilege when issuing API tokens.

See [`docs/API.md`](docs/API.md) for endpoint details.

## `dz` CLI

The repository includes `scripts/dz.py` as a small reference API client.
```bash
export DROPZONE_URL=https://dropzone.example.com
export DROPZONE_TOKEN='dz_...'

python scripts/dz.py health
python scripts/dz.py upload suspicious.exe
python scripts/dz.py files --query suspicious
python scripts/dz.py info <sha256>
python scripts/dz.py download <sha256>
python scripts/dz.py paste notes.txt --syntax text
```

For convenience:
```bash
chmod +x scripts/dz.py
sudo install -m 0755 scripts/dz.py /usr/local/bin/dz
```

## Tests
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
pytest -q
```

GitHub Actions runs compilation and smoke tests on pushes and pull requests.

## Security
MARE DropZone may be used to store hostile or untrusted files. Review [`SECURITY.md`](SECURITY.md) and [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) before exposing an installation to users.

Important properties include:
- client filenames are not used as storage paths;
- stored filenames are application-generated;
- downloads are forced as `application/octet-stream` with `nosniff`;
- destructive browser actions require CSRF tokens;
- login passwords use Argon2id;
- API token plaintext is displayed only at creation;
- production mode rejects unsafe session/host configuration;
- Uvicorn is loopback-only in the supplied production deployment.

## Versioning
This repository is the initial **v1.0.0** release. The first supported API contract is `/api/v1`.

## License
MARE DropZone is released under the MIT License. See [`LICENSE`](LICENSE).
