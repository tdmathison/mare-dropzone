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
