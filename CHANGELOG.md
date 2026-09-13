# Changelog

All notable changes to MARE DropZone will be documented in this file.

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
