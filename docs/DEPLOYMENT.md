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

## JoeSandbox foundation

Upgrade from a tested checkout with the usual backup and `sudo
./deploy/update.sh` procedure. Startup creates the environment catalog and idempotency receipts. On SQLite,
the startup migration expands the Phase 1 status constraint transactionally
to include `requested`, retaining existing analyses. Back up the SQLite
database and credential files before the update. A file deletion
clears the analysis record's file reference while retaining the historical record.

Set a separate random 32-byte, URL-safe base64 encryption key in the
protected service environment before saving a JoeSandbox key:

```bash
python3 -c 'import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())'
sudoedit /etc/dropzone/dropzone.env
sudo systemctl restart dropzone
```

Store the generated value as `DROPZONE_FEATURE_ENCRYPTION_KEY`. Include the
protected environment and the protected storage directory in coordinated
backups. Losing or changing the encryption key requires re-entering the
JoeSandbox API key. DropZone uses the existing feature credential directory
and encrypts JoeSandbox keys using authenticated AES-GCM. Previously saved credentials retain their original format. New or replaced
VirusTotal keys use the same encryption service when a valid shared key is
configured. Legacy VirusTotal setups without a key can continue using protected
credential files. An encrypted credential requires the original encryption key.
Keep the existing key across upgrades. Process environment variables, including
systemd's EnvironmentFile values, take precedence over dotenv values.

1. Open **Settings → Features → JoeSandbox Integration** and enable it.
   Use the provider's HTTPS API base ending in `/api`. The Joe Security SDK's
   Cloud endpoint is preapproved. For another instance, add its exact HTTPS
   API base to the comma-separated `DROPZONE_JOESANDBOX_ENDPOINTS` service
   setting and allow the destination through the approved outbound proxy or
   firewall. Restart after changing service settings.
2. Enter the key. **Test Connection** can use draft values and does not save
   them. The probe calls Joe Security's server information and system
   discovery operations, verifies TLS, honors proxy configuration, and
   rejects redirects. It sends no file, URL sample or case data.
3. Choose a system from the discovered environment dropdown if a default is
   wanted. A blank default leaves it unspecified. Save the settings. A blank key retains the
   saved key, and **Remove credential** deletes it explicitly.
4. Test the endpoint and credential to refresh discovery. DropZone caches
   the results by provider, endpoint and effective credential without retaining
   draft keys. Catalogs become stale after 24 hours. Endpoint or key changes
   need a matching discovery. An unavailable saved default remains selected in
   configuration and is excluded from new requests. A successful probe
   establishes access to the tested operations and cannot establish analysis
   or download entitlement. Disabling the feature preserves its settings and
   records.

**View sandbox analyses** plus normal **Files** access unlocks the dashboard
and file sections. **View sandbox report references** controls the report
column data independently. **Manage sandbox provider settings** delegates
JoeSandbox settings without granting VirusTotal administration. **Request sandbox analyses** grants explicit local request creation with
normal **Files** access. Set `DROPZONE_SANDBOX_REQUESTS_ALLOWED=false` in
the service environment to disallow local requests deployment-wide. **Cancel
sandbox analyses** remains reserved. Anonymous sessions can use file-scoped
requests and history when authorized by a private File Details Link.

The sandbox provider protocol separates credential resolution through the
feature registry, endpoint validation, read-only capability discovery, status
normalization, and report reference validation. The analysis table references
providers by ID and supports multiple records per file. A record can move from
queued to running, unknown, or a terminal state. Running can move to unknown
or a terminal state. Unknown can move to a known state. Completed, failed,
and cancelled are terminal. Provider completion requires an authoritative
provider response. Requests remain local when an approved processor is
unavailable. The in-process worker supports an approved processor if one is
registered. Status synchronization is manual.

See [the sandbox API contract](API.md#sandbox-foundation) and
[the Joe Security API wrapper](https://github.com/joesecurity/jbxapi/blob/master/jbxapi.py).

If JoeSandbox connects but fails discovery, inspect the sanitized journal:

```bash
sudo journalctl -u dropzone.service -b --no-pager | grep -F 'joesandbox operation='
```

The log distinguishes transport, HTTP, JSON, and system normalization failures.
It records the recognized envelope fields and counts of unfamiliar fields,
without printing response bodies or account information. A failed probe
retains the previous successful catalog and its original timestamp. A
successful empty discovery replaces it with an empty catalog. Settings shows
the timestamp for the saved endpoint and credential snapshot separately from
the latest test result in the current session. The journal also records
accepted and replayed request IDs with their origin. Use the persisted audit
events for processing, synchronization, and report availability outcomes.

### Private File Details Links and anonymous sandbox requests

After a successful web upload or acquisition, save the **File Details Link**
separately from the **Download URL**. The details link works in a new browser
session. Its capability travels in the URL fragment, so web server access logs
see only the landing path. The browser redeems it in a POST with a CSRF token.
The server checks the file-scoped grant on every visit. Private details responses
use `no-store`, `no-referrer`, and `noindex`. Opening the link requires JavaScript.

The upgrade creates the additive `private_file_shares` table at startup.
Use the usual backup and `sudo ./deploy/update.sh` procedure. Preserve both the
database and `DROPZONE_SESSION_SECRET` across restores and upgrades. Changing
the session secret invalidates previously issued details links. In **Files**,
use **Revoke File Details Link** to revoke future and already-redeemed details
access. Deleting the file also removes its capability. Revocation leaves the
separate, previously issued Download URL under its original authorization rules.

**Allow anonymous sandbox analysis** starts off. Enable it in
**Settings → Features → JoeSandbox** only for approved networks. This also
requires JoeSandbox to be enabled and operational with a fresh environment
catalog and deployment request policy enabled. Anonymous requests are limited
to three accepted requests per client address and 20 globally per rolling hour,
with at most one active anonymous request per file. Keep the trusted reverse
proxy configuration and existing network restrictions in place.

An authorized anonymous request creates a local record. The capability permits
viewing anonymous analysis records associated with that file. Validated report
references may require a separate JoeSandbox login. The global Sandbox
dashboard and the versioned REST API retain their existing authentication.
Existing anonymous history remains visible when the feature or anonymous
requests are disabled.

### JoeSandbox provider contract and Phase 3 upgrade

The [Joe Security SDK](https://github.com/joesecurity/jbxapi/blob/master/jbxapi.py)
uses an `apikey` form field for authenticated operations and extracts
successful data from the `data` envelope. DropZone currently uses server
information and system discovery. The SDK also documents server availability,
analysis status keyed by the numeric `webid`, and report resources keyed by
that ID and the report type. Access to a specific operation or report depends
on the tenant's credentials, permissions, and subscription. A successful
server probe alone does not establish those permissions.

### Production upgrade and activation checks

From the release checkout, use the normal production update after backing up
SQLite, protected storage, and the service environment.

```bash
sudo systemctl stop dropzone
backup_dir=$(sudo mktemp -d /var/backups/dropzone.XXXXXX)
sudo tar -C / -cpf "$backup_dir/dropzone.tar" \
  var/lib/dropzone srv/dropzone/files etc/dropzone/dropzone.env
sudo ./deploy/update.sh
sudo systemctl is-active dropzone
curl -fsS https://dropzone.example.com/api/v1/health
```

Startup creates the additive `sandbox_processing_jobs`, `sandbox_status_sync`,
and `sandbox_discovery_diagnostics` tables, along with
`sandbox_refresh_leases` if it does not already exist. Existing records, receipts,
encrypted settings, and private links remain readable. The worker runs inside
the existing single-process Uvicorn lifespan and uses SQLite. No new dependency,
service, Nginx change, or manual migration is required. Confirm the installed
JavaScript and CSS load from the updated release before testing from the
browser. On the production host verify the existing Nginx HTTPS routes,
including MWS, and review the systemd journal for startup errors.

For rollback, stop the service and retain a copy of the current database and
storage. Use the previous known-good release with the coordinated pre-upgrade
backup if the previous version cannot use the upgraded database. Restoring the
pre-upgrade backup also rolls back writes made after it. Preserve the original
encryption key and protected environment with the backup.

### Submission processor contract

`APPROVED_PROCESSORS` in `app/sandbox_provider.py` is a process-local mapping
from the existing provider ID to a processor instance. Startup can register
`JoeSandboxProcessor` under `joesandbox` before starting the SQLite worker.
It requires a code-supplied `REVIEWED_JOE_SUBMISSION` operation that implements
`JoeSubmissionOperation` and approves the active configuration. Startup
validates provider identity, the operation interface, the allowed endpoint,
the saved credential, and deployment request policy. It skips duplicate
registration and releases its registration after the worker stops.
Production rejects directly injected fixture processors. The release ships
without a reviewed submission operation, so production stays unregistered.
No environment flag, plugin loader, or external approval service provides
that operation.

| Interface | Contract |
| --- | --- |
| `approved_for(configuration_context: str) -> bool` | Synchronously approve the active provider, endpoint and credential context. The application constructs the opaque context using an HMAC over the provider ID, API endpoint and effective credential, keyed by the deployment session secret. A changed endpoint, credential or session secret produces a different context. |
| `async process(request: ProcessingRequest) -> ProcessingResult` | Receives the immutable internal `request_id`, DropZone `file_id` and provider-issued `environment_id`. Returns an authoritative `provider_analysis_id` and provider `status`. For JoeSandbox the ID must be the numeric analysis web ID. |
| `NotDispatched(retry_after=None)` | Signals definite absence of an external analysis. A definitive pre-dispatch rate limit may schedule up to three attempts. |

The request is metadata only. DropZone persists the requester principal and
approved context on the job and rechecks identity or file grant, disclosure
policy, readiness, environment availability, and context before dispatch.
The worker sends only request metadata. The concrete processor passes the
tenant's existing encrypted-resolver credential and options to the reviewed
operation, after binding approval to the active context. Credential and
endpoint changes invalidate the startup binding. Restart after changing
configuration to evaluate approval for the new context. A production operation
still needs a reviewed way to access only the authorized artifact, subject to
archive protection and approved disclosure rules. No file transfer is supplied
by the processor boundary itself.

The API receipt deduplicates matching requests under the same principal and
idempotency key. The worker carries the same internal request ID across safe
retries and blocks a second dispatch for the same file, provider and
environment while a dispatch remains unconfirmed. The contract supplies no
provider-side idempotency guarantee or reconciliation method. Timeouts,
interrupted dispatch, and unusable receipts produce an uncertain state and
require reconciliation. DropZone does not retry uncertain work on restart.

The SDK distinguishes a submission ID from the analysis web IDs available
through submission lookup. The processing interface has no durable
intermediate submission receipt or method for associating multiple analysis
IDs with a request. A reviewed processor needs a reliable way to reconcile
that boundary before it can return a confirmed analysis. Prior local-only
requests do not gain processing jobs when a processor is registered.

Settings shows registration validity separately from connection verification
and live readiness. The processor approval method returns a single Boolean,
so DropZone can show whether it accepted the current context. Specific
reasons for a decline remain the responsibility of the processor.


Keep `DROPZONE_JOESANDBOX_STATUS_LOOKUP_ALLOWED=false` until the configured
tenant is approved for the SDK's read-only analysis lookup. To opt in, set
`DROPZONE_JOESANDBOX_STATUS_LOOKUP_ALLOWED=true` in
`/etc/dropzone/dropzone.env` and run `sudo systemctl restart dropzone`. The
reader only accepts numeric analysis web IDs linked by an approved processor
under the active endpoint and credential context. This opt-in therefore does
not activate existing unlinked requests. The reader preserves HTTP proxy and
TLS validation, uses persistent refresh cooldowns, and stops after terminal
status. To allow manual HTML report checks for completed linked analyses, the
tenant must also approve report access. Enable
`DROPZONE_JOESANDBOX_REPORT_CHECK_ALLOWED=true` alongside status lookup and
restart the service. DropZone opens the authenticated HTML resource request
and checks for an HTTP 200 attachment response. It closes the response
without reading or storing the body. Ambiguous responses leave availability
unverified. The saved reference is the linked analysis web ID and requires
separate provider authentication for report access.

### Harmless live validation

1. Obtain explicit approval for the tenant, its disclosure and quota policy,
   and one identified harmless fixture. Confirm that a reviewed submission
   and reconciliation operation is installed. The shipped release has none.
2. Save the approved HTTPS endpoint and tenant credential under
   **Settings → Features → JoeSandbox**. Test the connection, verify the
   discovered catalog and saved default, then confirm live processor
   registration and approval. Enable the separately approved status and report
   operations as needed.
3. Upload the approved fixture and save its private File Details Link. Create
   one authorized analysis request. Record the internal ID and verify that
   the worker associates the provider's authoritative analysis web ID.
   If dispatch is uncertain, reconcile the original request under the tenant's
   process before attempting any new submission.
4. Use dashboard or REST manual refresh to confirm the provider status,
   synchronization timestamp, and persistence after reloading. Once complete,
   use authorized manual refresh to check HTML report availability. Verify the
   report reference on the dashboard and using the scoped REST API.
5. Reopen the private link in a fresh browser session for a test request
   permitted under the anonymous policy. Verify file-scoped history and that
   unrelated analysis records and the global dashboard remain inaccessible.

The [Joe Security SDK](https://github.com/joesecurity/jbxapi/blob/master/jbxapi.py)
documents analysis lookup by web ID and authenticated report resource retrieval.
