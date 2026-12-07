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
3. Creates the virtual environment at its final path, `/opt/dropzone/.venv`,
   and installs dependencies using that Python interpreter.
4. Generates `/etc/dropzone/dropzone.env` on first install.
5. Creates persistent database/sample/temp directories.
6. Runs `python -m pip check` and verifies that the `dropzone` service account
   can run the interpreter and import Uvicorn and the application.
7. Configures the hardened systemd unit and creates an Nginx TLS site on a
   fresh installation.
8. Enables and starts DropZone and NGINX.

Subsequent installer runs keep the existing environment file and DropZone
Nginx site, including any MWS routes or CIDR rules. Run deployment scripts from
a separate checkout outside `/opt/dropzone`.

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

The updater preserves `/etc/dropzone/dropzone.env`, the SQLite database and
feature settings, stored files and credentials, the TLS files, and Nginx
configuration. It validates the runtime before starting the service. It
rebuilds missing, broken, or relocated virtual environments directly at
`/opt/dropzone/.venv`. If a replacement fails validation, the updater restores
the previous environment and reports the failed check.

### Recover from a systemd EXEC error

`Failed at step EXEC spawning /opt/dropzone/.venv/bin/uvicorn` means systemd
could not execute the wrapper. The wrapper may be missing, or the interpreter
named on its first line may no longer exist after the virtual environment was
moved. A virtual environment should be rebuilt at its destination rather than
copied from another directory.

From a checkout containing the fix, outside `/opt/dropzone`, run:

```bash
sudo apt-get update
sudo apt-get install -y python3-full python3-venv
sudo ./deploy/update.sh
sudo systemctl show --property=ExecStart --value dropzone.service
sudo systemctl --no-pager --full status dropzone.service
curl -fsS https://dropzone.example.com/api/v1/health
```

The updater migrates the former launcher in the installed unit in place, keeping
its arguments and hardening settings. The effective command should begin with
`/opt/dropzone/.venv/bin/python -m uvicorn`. If a local systemd drop-in still
sets `ExecStart`, identify it with `sudo systemctl cat dropzone.service`, change
its launcher to the same Python module form while retaining its arguments, and
rerun the updater. For a new host that lacks the environment file or the service
account, run the [installer with TLS and hostname arguments](#automated-install).

To reproduce the preflight on the installed runtime and inspect startup errors:

```bash
cd /opt/dropzone
sudo -u dropzone /opt/dropzone/.venv/bin/python -m pip check
sudo -u dropzone env DROPZONE_ENV_FILE=/dev/null \
  /opt/dropzone/.venv/bin/python -B -c 'import uvicorn, pyzipper, app.main, app.cli'
sudo journalctl -u dropzone.service -b -n 80 --no-pager
```

An unsuccessful preflight exits before starting DropZone. After resolving the
reported package-index, permissions, or import error, rerun the same deployment
command.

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

## VirusTotal acquisition

DropZone uses the official VirusTotal v3 file report and download endpoints.
Confirm that the organization’s license and credential authorize sample
downloads and the intended storage and sharing. A credential that only
queries file reports does not authorize downloading. See the
[VirusTotal download API reference](https://docs.virustotal.com/reference/files-download).

Open **Settings → Features** as an administrator. Enable **VirusTotal File
Acquisition**, enter the system-wide key, configure the limits, and select
**Save Settings**. Changes take effect on the next request. **Test Connection**
uses the key currently entered in the form, or the saved or environment key
when that field is blank. The test leaves draft values and persisted settings
intact. Connection Status shows the most recent test in the current browser
session. The test requests file-report metadata for a fixed harmless hash.
A completed acquisition is the evidence that a managed key was able to
download a file.

DropZone stores UI-managed credentials as service-owned `0600` files under
`/srv/dropzone/files/.feature-secrets` in production. The directory is `0700`.
The database stores a reference, not the key. Include this directory in protected
backups of the file store. A blank credential field preserves the current
credential. **Remove credential** removes the managed key and suppresses
environment fallback. Disabling the feature retains its configuration.

The legacy `DROPZONE_VIRUSTOTAL_ENABLED`, `DROPZONE_VIRUSTOTAL_MAX_BYTES`,
`DROPZONE_VIRUSTOTAL_TIMEOUT`, `DROPZONE_VIRUSTOTAL_CONCURRENCY`, and
`DROPZONE_VIRUSTOTAL_QUEUE_LIMIT` values initialize the effective state until its
first save. Thereafter, the database settings take precedence. An existing
`DROPZONE_VIRUSTOTAL_API_KEY` remains a fallback until an administrator replaces
or explicitly removes it. The UI identifies an environment-supplied credential.
The following service-level limits still apply:

| Environment variable | Default | Meaning |
| --- | --- | --- |
| `DROPZONE_VIRUSTOTAL_CONNECT_TIMEOUT` | `5` | Connection timeout in seconds |
| `DROPZONE_VIRUSTOTAL_DISK_RESERVE_BYTES` | `268435456` | Free space to reserve on the storage filesystem, plus working space for each configured worker |
| `DROPZONE_MAX_UPLOAD_BYTES` | `10737418240` | Upper bound on the feature’s file size setting |

Default managed limits are 100 MiB per acquisition, 120 seconds per provider
request, one concurrent acquisition and 16 pending plus running jobs. Anonymous
acquisition is off by default. When enabled, its default rolling limits are
three accepted jobs per client address and 20 across all clients per hour.
Adjust these values to the organization’s usage agreement and quota.
A session and a network address can each have one active anonymous job.
The anonymous queue can occupy at most half the total queue, rounded down with
a minimum of one slot, and queued authenticated jobs are prioritized.

Keep the existing single Uvicorn process. A storage-directory lock prevents
two processes from managing the same queue. A user can have one active job,
counting both web and API requests. DropZone serializes active jobs with the
same requested hash. On restart pending jobs can resume, while interrupted
in-progress jobs are marked failed and their staging paths are cleaned. Jobs
already running at the moment an administrator disables acquisition or changes
settings may finish under their original configuration. Pending jobs are checked
against current policy before contacting VirusTotal.
The queue, token bindings, job ownership, and acquisition history live in
SQLite. Keep the existing backup procedure for the database and file storage.

Allow outbound HTTPS on TCP 443 to `www.virustotal.com`, the documented signed
download host `vtsamples.commondatastorage.googleapis.com`, and trusted provider
download hosts under `virustotal.com` and `storage.googleapis.com`.
Allow outbound DNS or use the existing outbound proxy. HTTPX respects
`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `NO_PROXY` and verifies TLS.
DropZone strips the API key before following signed download redirects.
No inbound firewall changes are required. Only enable anonymous acquisition on
approved networks with an applicable Nginx CIDR policy. The Nginx proxy must
overwrite `X-Forwarded-For` with `$remote_addr` and Uvicorn must trust only the
local Nginx proxy. Retain existing CIDR allow and deny directives. Authenticated
users always follow role-based access, and the REST API always requires a token.
Anonymous job status and results require the initiating browser session. The
result contains the same capability download link used by existing DropZone
uploads. Treat that link as a secret.

Administrators have the acquisition permission by default. Grant
**Acquire files from VirusTotal** on an existing custom role to delegate it.
For web use the role also needs **Upload**. To issue a token with
`files:acquire`, the creator needs both **API** and the acquisition
permission. Status polling uses the original token. Add `files:read`
only if the integration needs normal authenticated file downloads.

DropZone reuses a verified, present file only if it was previously acquired
by the same web user, exact API token, or anonymous browser session, meets the active file-size cap, and
uses the current archive policy. Local uploads and other principals’ results
are excluded from reuse. Duplicate content can therefore be stored when
different principals request it. Existing DropZone file access policies
continue to apply.

If a job fails, check its error code or the audit event. A report plus a
content-unavailable error means VirusTotal could not serve the file.
A permission error requires checking the credential’s download entitlement.
For connectivity or timeouts, check the outbound proxy, DNS and TLS trust.
For insufficient storage, check free space in the file storage filesystem.
DropZone does not retry provider quota rejections automatically. Managed settings
show recent quota or connectivity failures as temporarily unavailable. Acquisition
and configuration audit events record operational metadata and credential
presence only.

### Diagnose an acquisition failure

Copy the Job ID from the web error or use the API acquisition job’s `id`.
On the DropZone host, replace the value below with that ID:

```bash
job_id='PASTE-JOB-UUID-HERE'
sudo journalctl -u dropzone --since '30 minutes ago' --no-pager | grep -F "job=$job_id "
```

For connection tests or service-level credential retrieval failures:

```bash
sudo journalctl -u dropzone --since '30 minutes ago' --no-pager |
  grep -E 'operation=connection_test|operation=client_setup|stage=credential_retrieval'
```

The provider entries show the metadata, authorized download, or signed
download operation, with HTTP status, sanitized content type and provider
error code, redirect flag, duration, and classification. Acquisition entries
identify verification, storage, or result registration failures. A
`untrusted_or_missing_redirect` reason warrants checking the approved
download hosts with VirusTotal. `html_from_api` or
`unexpected_json_content_type` warrants checking the outbound gateway or
proxy. A `407` or `proxy_authentication` warrants checking proxy
authentication. For `tls_verification`, verify the service CA configuration.
Job logs omit API keys, signed URLs, proxy credentials, and response bodies.

### Upgrade an existing deployment

From a checkout containing this release, stop DropZone, back up the database,
file storage, and protected environment, then run the existing updater.
These commands use the default production paths.

```bash
sudo systemctl stop dropzone
backup_dir=$(sudo mktemp -d /var/backups/dropzone.XXXXXX)
sudo tar -C / -cpf "$backup_dir/dropzone.tar" \
  var/lib/dropzone srv/dropzone/files etc/dropzone/dropzone.env
sudo ./deploy/update.sh
sudo systemctl is-active dropzone
curl -fsS https://dropzone.example.com/api/v1/health
```

Replace the example host with the deployed hostname. Normal startup creates
the additive `feature_settings` and `anonymous_acquisitions` tables and creates
the existing acquisition tables if upgrading from a version that predates them.
Previously configured environment defaults take effect immediately and existing
files, jobs, and tokens require no backfill.

Before enabling anonymous acquisition on an upgraded installation, edit the
active DropZone Nginx site (normally `/etc/nginx/sites-available/dropzone`) and
set the proxy header below. Preserve the site’s hostname, TLS and CIDR rules.

```nginx
proxy_set_header X-Forwarded-For $remote_addr;
```

```bash
sudo nginx -t
sudo systemctl reload nginx
```

Then open **Settings → Features**, save the feature settings and run **Test
Connection**. Verify local upload and an authorized harmless acquisition in
the target deployment.

## JoeSandbox Submissions

DropZone uses JoeSandbox's multipart submission API after an authorized analyst confirms external disclosure. Validate the integration with an explicitly approved harmless fixture before enabling production use.

1. Back up the database and storage directory before upgrading. Startup creates the submission history table for new installations and adds missing nullable `submission_id` and `service_url` columns without rewriting existing records.
2. Keep `DROPZONE_SESSION_SECRET` strong and stable. It protects the saved JoeSandbox API key. Re-enter the key after rotating the session secret.
3. For Cloud Pro, enter `https://jbxcloud.joesecurity.org/api`. For an on-premises service, configure `DROPZONE_JOESANDBOX_ALLOWED_API_URLS` with the exact approved HTTPS API roots. Keep the deployment's trust store, outbound restrictions and proxy settings. Known Cloud endpoints require analyst acceptance in the submission dialog. For a custom Cloud API host that also uses the vendor Cloud terms, `DROPZONE_JOESANDBOX_ACCEPT_TERMS=true` enables the same per-submission prompt. This setting does not grant acceptance. If the provider requires account-level acceptance, sign in to the JoeSandbox account and complete its prompt.
4. In **Settings → Features → JoeSandbox Submissions**, save the URL and an entitled API key. **Test Connection** verifies authenticated discovery. Use **Files** and **Submit files to JoeSandbox** permissions for analysts authorized to disclose artifacts under your organization's policy.
5. From **File Details**, choose an analysis system and confirm external disclosure. DropZone verifies the original byte length and SHA-256 before upload. It opens only its own storage wrapper when present. An original archive and its password protection are preserved.
6. A confirmed response records the submission ID. Use **Refresh analysis** to look up the WebID and website analysis ID. Refresh is a read-only provider operation and remains available to authorized users when new submissions are disabled. Existing links use the HTTPS service recorded at submission time, subject to the outbound allowlist. History rows created before service binding remain visible.

The application makes one submission request per confirmation. After an uncertain outcome or failure to persist a provider-confirmed submission, check JoeSandbox before attempting another submission. [JoeSandbox Python SDK](https://github.com/joesecurity/jbxapi/blob/master/docs/api.md)

## Private file links

Upload and acquisition results offer separate bearer links for download and read-only File Details. The details link grants read-only access to that file's metadata and download link by default. It does not grant access to the inventory, authenticated JoeSandbox history, or deletion. Deleting the file invalidates both links. Upgrading adds a nullable, uniquely indexed details token column. Existing download tokens remain unchanged. A legacy file receives a details token when its authorized result or authenticated File Details page is opened.

DropZone builds links using the validated request host and scheme. The supplied NGINX configuration forwards the configured public server name and HTTPS scheme to Uvicorn. For an existing installation, apply the bearer URL logging changes from `deploy/nginx-dropzone.conf` to the active site configuration. If you use another reverse proxy or request logger, exclude or redact `/d/` and `/f/` request targets and never log response bodies for these routes.


**Anonymous JoeSandbox access** is off by default. Administrators can opt in under **Settings → Features → JoeSandbox Submissions**. When enabled, holders of existing or new Private File Details links can request analysis of the linked file, subject to the feature toggle, server-side CSRF checks, external-disclosure confirmation, and any required JoeSandbox terms. Private Download URLs remain download-only. Review provider entitlements, sample-sharing terms, and your organization's external disclosure policy before enabling access.

DropZone reserves each anonymous submission attempt in the audit log before contacting JoeSandbox. It allows one attempt per file, two per source IP per rolling hour, and five total per rolling day. An attempt counts even if JoeSandbox rejects it or its outcome is uncertain. Opening the system picker is limited to ten requests per source IP and thirty total per rolling hour. Keep the trusted reverse proxy client-IP configuration and retain quota audit entries for these limits to function across restarts.
