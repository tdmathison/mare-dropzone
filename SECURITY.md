# Security Policy

MARE DropZone may store potentially malicious or otherwise untrusted files. Treat every uploaded object as hostile.

## Supported versions

Security fixes are provided for the latest released version.

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

## Deployment expectations

- Run DropZone as the dedicated unprivileged `dropzone` account.
- Expose NGINX rather than Uvicorn directly to the network.
- Use TLS in production.
- Keep `DROPZONE_SESSION_HTTPS_ONLY=true` in production.
- Generate a unique, high-entropy session secret.
- Configure explicit trusted hostnames.
- Prefer a dedicated `/srv/dropzone` filesystem mounted `noexec,nodev,nosuid` where feasible.
- Restrict interactive shell access to the host.
- Protect and back up both SQLite metadata and stored files.
- Keep the operating system and Python dependencies patched.

## API tokens

API tokens are bearer credentials. Anyone possessing a token can perform the actions granted by its scopes.

- Use least privilege.
- Use separate tokens for separate users or automation contexts.
- Never commit tokens to source control.
- Revoke tokens that are no longer required or may have been exposed.
- Plaintext token values are intentionally displayed only once.

## File handling

Password-protected ZIP wrapping is enabled by default. DropZone uses AES-256 ZIP encryption through `pyzipper`. Hashes retained by DropZone are calculated from the original uploaded bytes before ZIP creation.

The configured archive password and the password associated with each archived file are recoverable application metadata, not one-way password hashes. Protect the SQLite database and its backups accordingly. Login passwords remain Argon2id hashes and API tokens remain SHA-256 digests.

DropZone does not execute uploaded files. Client-provided filenames are retained only as metadata/download names and are not used as filesystem paths.

The application does not attempt to determine whether uploaded content is malicious or safe. Do not configure external processors in a way that automatically executes uploaded content.

## Reporting a vulnerability

Please avoid opening a public issue for an unpatched security vulnerability.

Use GitHub's private vulnerability reporting feature when it is enabled for the repository, or contact the repository maintainer privately using the contact method published on the repository profile.

Include enough information to reproduce and understand the issue, but do not attach live malware, credentials, API tokens, private keys, or other sensitive data.
