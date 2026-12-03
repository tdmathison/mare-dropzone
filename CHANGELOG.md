# Changelog

All notable changes to MARE DropZone will be documented in this file.

## Unreleased

- Fixed VirusTotal’s Test Connection action to preserve draft settings and
  test an unsaved or saved key independently. Added credential and connection
  feedback, support for the documented signed download host, and sanitized job
  diagnostics.

- Manage VirusTotal under Settings → Features, with live configuration,
  protected credential storage, a report-only connection test, and opt-in
  anonymous acquisition with session ownership and rolling rate limits.

- Added optional VirusTotal file acquisition by MD5, SHA-1, or SHA-256 from
  the Upload page and scoped REST API, with durable jobs, independent hash
  verification, and the existing DropZone storage and archive policy.

## [1.0.0] - 2026-09-12

### Added

- Initial public release.
- Web-based file upload and randomized download links.
- Optional AES-256 password-protected ZIP storage.
- Original-upload MD5, SHA-1, and SHA-256 hashing.
- Paste creation and raw paste retrieval.
- Local Argon2id authentication.
- User administration, temporary passwords, forced password changes, and last-login tracking.
- Role-based access control with built-in and custom roles.
- File/paste inventory, search, detail, and deletion workflows.
- Audit logging.
- Scoped bearer-token REST API under `/api/v1`.
- `dz` reference CLI.
- Copy-to-clipboard controls for generated file and paste URLs.
- NGINX/systemd deployment assets and production configuration validation.
- GitHub Actions CI and regression tests.
