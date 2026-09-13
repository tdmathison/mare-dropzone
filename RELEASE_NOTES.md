# MARE DropZone v1.0.0

Initial public release of MARE DropZone.

## Highlights

- File upload, storage, retrieval, search, and deletion
- Optional AES-256 password-protected ZIP storage, enabled by default
- Original-file MD5, SHA-1, and SHA-256 hashing
- Paste creation with rendered and raw URLs
- Local user authentication and self-service password changes
- User administration with temporary-password workflows
- Role-based access control and custom roles
- Audit logging
- Scoped `/api/v1` bearer-token API
- `dz` reference command-line client
- NGINX/systemd production deployment assets for Ubuntu 26.04 LTS
- GitHub Actions smoke/regression tests

This release uses a clean initial database schema and does not include compatibility migrations for development builds that preceded v1.0.0.
