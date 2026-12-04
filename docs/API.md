# DropZone REST API v1

Base path:

```text
/api/v1
```

Except for `/health`, API endpoints require:

```http
Authorization: Bearer dz_<token>
```

## Health

```text
GET /api/v1/health
```

No token required.

## Files

```text
POST   /api/v1/files
GET    /api/v1/files
GET    /api/v1/files/{identifier}
GET    /api/v1/files/{identifier}/download
DELETE /api/v1/files/{identifier}
```

`identifier` may be the DropZone UUID, MD5, SHA-1 or SHA-256.

### Upload

Required scope: `files:write`

Multipart field:

```text
sample
```

Example:

```bash
curl -H "Authorization: Bearer $DROPZONE_TOKEN" \
  -F 'sample=@sample.exe' \
  https://dropzone.example.com/api/v1/files
```

### Search/list

Required scope: `files:read`

Optional query parameters:

```text
q=<filename-or-hash-fragment>
limit=<1-500>
```

### Download

Required scope: `files:read`

Responses are forced to `application/octet-stream`. When upload protection was enabled at ingestion, the response is the password-protected ZIP rather than the original object. File metadata includes `is_archived` and, for archived objects, `archive_password`; hashes and `size` continue to describe the original uploaded file. The reference `dz` client automatically appends `.zip` to its default output filename for archived objects.

### Delete

Required scope: `files:delete`

## Pastes

```text
POST   /api/v1/pastes
GET    /api/v1/pastes
GET    /api/v1/pastes/{id}
GET    /api/v1/pastes/{id}/raw
DELETE /api/v1/pastes/{id}
```

### Create

Required scope: `pastes:write`

JSON body:

```json
{
  "title": "Case notes",
  "syntax": "text",
  "content": "example content"
}
```

Supported syntax labels:

```text
text json xml yaml python powershell bash javascript c cpp assembly
```

### Read/list

Required scope: `pastes:read`

### Delete

Required scope: `pastes:delete`

## Error format

FastAPI errors use a stable JSON `detail` field, for example:

```json
{"detail":"File not found."}
```

Typical status codes:

```text
400 malformed request
401 missing/invalid/revoked bearer token
403 valid token missing required scope
404 object not found
413 upload/paste exceeds configured size
```

## Versioning policy

Clients should use `/api/v1` explicitly. Backward-incompatible changes should be introduced under a new API namespace.

## Acquire a file from VirusTotal

Send `POST /api/v1/files/acquire` with a bearer token that has `files:acquire`.
The token must be created by an active, authorized user through DropZone’s API
management page. The creator must retain the acquisition role permission.
Settings → Features controls availability and the system-wide credential.
Enabling anonymous browser acquisition does not change this API’s authentication.
The request body is JSON:

```json
{"provider": "virustotal", "file_hash": "0123456789abcdef0123456789abcdef"}
```

`file_hash` accepts hexadecimal MD5 (32 characters), SHA-1 (40), and SHA-256
(64). DropZone trims surrounding whitespace and accepts either letter case.
Site-wide upload protection applies automatically.

The POST returns **202 Accepted** with a `Location` header. Poll
`GET /api/v1/files/acquisitions/{id}` at the returned `status_url` using the
same token. Polling returns **200** for all job states. A valid token cannot
inspect jobs created by a different token or through the web interface.

| Response field | Meaning |
| --- | --- |
| `id`, `status_url` | Job identifier and URL for polling |
| `provider`, `requested_hash`, `hash_type` | Provider, normalized digest, and algorithm (`md5`, `sha1`, or `sha256`) |
| `status` | `pending`, `in_progress`, `completed`, or `failed` |
| `created_at`, `finished_at` | UTC timestamps. `finished_at` is null until the job is terminal |
| `error` | Null, or an object with a stable `code` and human-readable `message` |
| `file` | Null until completion. The file object includes `id`, `original_filename`, `content_type`, `size`, `md5`, `sha1`, `sha256`, `is_archived`, `uploaded_at`, `download_path`, and `download_url` |

The file object contains hashes independently calculated from the original
bytes. Use the ordinary authenticated download API with `files:read` to
retrieve the file and the standard file metadata endpoint to obtain its
archive password, when applicable. The job response contains no file content,
public bearer link, archive password, or provider credentials.

Submission and ownership errors use `detail.code` and `detail.message`:

| HTTP status | Codes |
| --- | --- |
| 401 | `authentication_required` |
| 403 | `permission_denied` |
| 404 | `job_not_found` for an unknown or inaccessible job |
| 422 | `invalid_hash`, `unsupported_provider`; malformed JSON or missing fields use FastAPI’s standard validation response |
| 429 | `user_busy`, `queue_full` |
| 502 | `invalid_credentials` or `provider_permissions` when the stored credential has been rejected |
| 503 | `disabled`, `missing_credentials`, `credential_unavailable`, `unavailable` |

Terminal job codes include `not_found`, `report_unavailable`, `content_unavailable`,
`invalid_credentials`, `provider_permissions`, `rate_limited`, `quota_exhausted`,
`provider_unreachable`, `provider_response`, `proxy_failure`, `proxy_authentication`,
`tls_verification`, `tls_failure`, `timeout`, `too_large`,
`insufficient_storage`, `hash_mismatch`, `permission_denied`, `disabled`,
`missing_credentials`, `credential_unavailable`, `unavailable`, `interrupted`, and `ingestion_failed`. Wait before
resubmitting rate-limited requests. A completed job whose file has since been
deleted has `file: null` and `error.code: "file_deleted"`.

An identical active request from the same token returns the existing job.
A new request can complete immediately by reusing a verified file previously
acquired by that token if it still exists, meets the current size limit, and
matches the current archive policy. See the [deployment guide](DEPLOYMENT.md#virustotal-acquisition)
for setup, access, and operational limits.

## Sandbox foundation

The sandbox API uses existing bearer tokens. Reads require `sandbox:read`. Analysis
operations additionally require `files:read`, which follows DropZone's
existing file inventory access model. Include `sandbox:reports` to see
validated report references. A reference is an opaque identifier, not a
download URL or credential.

| Method and path | Response |
| --- | --- |
| GET `/api/v1/sandbox/providers` | `items` contains enabled providers, their configured state, default platform, saved discovery results, and known capabilities. Add `include_disabled=true` to include disabled providers. |
| GET `/api/v1/sandbox/providers/{provider_id}/environments` | Cached catalog, default environment ID, discovery time, and freshness. |
| POST `/api/v1/sandbox/analyses` | Persist an authorized analysis request. See below. |
| GET `/api/v1/sandbox/analyses` | Paginated analyses. Accepts `q`, `provider`, `platform`, `status`, `limit`, and `offset`. |
| GET `/api/v1/sandbox/analyses/{id}` | One analysis and its normalized status. |
| POST `/api/v1/sandbox/analyses/{id}/refresh` | Manually synchronize an existing provider analysis. |
| GET `/api/v1/files/{identifier}/analyses` | Paginated analyses for an existing file ID or supported hash. |

A page contains `items`, `total`, `limit`, and `offset`. The default limit is
25 and the maximum is 100. An unknown file or analysis returns 404. Lists
remain readable when providers are disabled. Unverified capabilities and
missing report references are represented explicitly. Successful
authentication or platform discovery does not establish submission entitlement.

The response models and query parameters are also described by the existing
OpenAPI endpoint when enabled.

To create a local request, send `sandbox:request` and `files:read` in the
bearer token, an `Idempotency-Key` header (16–128 letters, digits, underscores,
or hyphens), and a JSON body with `file_id`, `provider`, `environment_id`,
`authorized: true`, and optional `external_case_id`. The file ID must be
DropZone's internal ID. The environment ID must appear in a fresh catalog for
the saved provider configuration. A successful POST returns `201` and a
persistent record in `requested` state. Reusing the same key and payload with
the same token returns the same record. A changed payload for that key returns
`409`. A stale catalog or disabled provider returns `409`, and unknown
environment IDs return `422`. In production the request remains local until a
submission processor is reviewed and registered.

### Request confirmation and provider status

Successful creation sets `Location` and includes `confirmation: "accepted_local"`,
the current status, and the record location. `external_submission` is true
only after a provider analysis ID has been linked. Repeat the original POST
with the same body, token, and key when the confirmation is lost. A replay
returns the original ID and its current state. A changed body for the same key
returns `409`.

```json
{
  "id": "d39406c1-eee3-49bc-b9df-4a254684d732",
  "request_id": "d39406c1-eee3-49bc-b9df-4a254684d732",
  "file_id": "6a18e02a-99ad-4c02-b146-10f39d38ec9e",
  "provider": "joesandbox",
  "environment_id": "example-system",
  "status": "requested",
  "provider_analysis_id": null,
  "processing_state": "local",
  "processing_error": null,
  "last_synced_at": null,
  "provider_status": null,
  "sync_error": null,
  "report_state": "pending",
  "report_reference": null,
  "confirmation": "accepted_local",
  "external_submission": false,
  "location": "/api/v1/sandbox/analyses/d39406c1-eee3-49bc-b9df-4a254684d732"
}
```

Processing states are `local`, `queued`, `processing`, `linked`, `failed`, and
`uncertain`. Inspect and reconcile an uncertain outcome before creating a
different request. Provider lifecycle status is separate from processing state.
The readiness object distinguishes discovery and credentials from submission,
status lookup, and report-reference capabilities. A successful discovery probe
leaves submission entitlement unverified unless a reviewed processor is approved
for the active configuration. Check `submission_provider_registered` and
`submission_provider_approved` separately. `anonymous_requests_available`
describes deployment and feature policy, with private-link authorization and
quotas enforced on each request. `last_verified_connection_at` is the saved
verification timestamp for the current endpoint and credential snapshot. The
readiness code reflects subsequent failures separately.

Refresh requires `sandbox:read`, `files:read`, an existing provider analysis ID,
and an approved reader. Errors use `detail.code` and `detail.message`. Throttled
responses include `Retry-After`. The API retains the last successful status and
timestamp during provider failures.

For JoeSandbox, an authorized manual refresh of a completed analysis may
check HTML report availability when the deployment opts in. This requires
`sandbox:reports` in addition to the status refresh scopes. A report-only
check preserves the last successful status synchronization timestamp.
An ambiguous provider response leaves report availability unverified.

Report state is `pending`, `unknown`, `unavailable`, `restricted`, or
`available`. A validated report reference is an opaque identifier available
only on completed analyses and requires `sandbox:reports`. The provider retains
control of report access.
