import base64
import logging
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta, timezone
from pathlib import Path
from uuid import uuid4

from Cryptodome.Cipher import AES
from pydantic import BaseModel, Field, SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import settings
from .models import FeatureSettings, utcnow
from .sandbox_provider import JOE, JoeOptions


logger = logging.getLogger("uvicorn.error.dropzone.features")


class VirusTotalOptions(BaseModel):
    allow_anonymous: bool = False
    max_bytes: int = Field(gt=0, le=2**63 - 1)
    timeout: float = Field(gt=0, le=900)
    concurrency: int = Field(ge=1, le=8)
    queue_limit: int = Field(ge=1, le=128)
    anonymous_per_hour: int = Field(default=3, ge=1, le=60)
    anonymous_global_per_hour: int = Field(default=20, ge=1, le=600)

    @property
    def effective_max_bytes(self) -> int:
        return min(settings.max_upload_bytes, self.max_bytes)


@dataclass(frozen=True)
class FeatureDefinition:
    id: str
    name: str
    description: str
    requirement: str
    options_template: str
    defaults: Callable[[], BaseModel]
    enabled_default: Callable[[], bool]
    environment_credential: Callable[[], SecretStr]
    can_test: bool = False
    encrypt_credential: bool = False
    audited_toggles: tuple[tuple[str, str], ...] = ()
    limit_fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class FeatureState:
    definition: FeatureDefinition
    enabled: bool
    options: BaseModel
    credential: SecretStr = field(repr=False)
    credential_source: str = "none"
    availability: str = "disabled"
    connection_result: str | None = None
    revision: str | None = None
    credential_unavailable: bool = False
    credential_error: str | None = None
    credential_encrypted: bool = False

    @property
    def operational(self) -> bool:
        return self.availability == "operational"

    @property
    def configured(self) -> bool:
        return bool(self.credential.get_secret_value())


def _defaults() -> VirusTotalOptions:
    return VirusTotalOptions(
        max_bytes=settings.virustotal_max_bytes,
        timeout=settings.virustotal_timeout,
        concurrency=settings.virustotal_concurrency,
        queue_limit=settings.virustotal_queue_limit,
    )


VIRUSTOTAL = "virustotal"
FEATURES = {
    JOE: FeatureDefinition(
        JOE, "JoeSandbox Integration", "View DropZone sandbox analysis records and discover available systems.",
        "An approved HTTPS API endpoint and a JoeSandbox API key.",
        "components/joesandbox_options.html", JoeOptions, lambda: False, lambda: SecretStr(""),
        can_test=True, encrypt_credential=True,
        audited_toggles=(("allow_anonymous_analysis", "ANONYMOUS_SANDBOX_ACCESS"),),
    ),
    VIRUSTOTAL: FeatureDefinition(
        VIRUSTOTAL,
        "VirusTotal File Acquisition",
        "Acquire files from VirusTotal by hash and store them directly within DropZone.",
        "A system-wide VirusTotal credential authorized for file downloads.",
        "components/virustotal_options.html",
        _defaults,
        lambda: settings.virustotal_enabled,
        lambda: settings.virustotal_api_key,
        can_test=True,
        audited_toggles=(("allow_anonymous", "ANONYMOUS_ACCESS"),),
        limit_fields=("max_bytes", "timeout", "concurrency", "queue_limit", "anonymous_per_hour", "anonymous_global_per_hour"),
    ),
}


def _secret_path(ref: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{32}", ref):
        raise ValueError("Invalid feature credential reference")
    return settings.storage_path / ".feature-secrets" / ref


def candidate_credential(value: object) -> SecretStr:
    if isinstance(value, str):
        value = value.strip()
        if not value or (len(value) <= 512 and value.isascii() and value.isprintable() and " " not in value):
            return SecretStr(value)
    raise ValueError("Invalid credential format")


CREDENTIAL_ERRORS = {
    "encryption_key_missing": "DROPZONE_FEATURE_ENCRYPTION_KEY is missing. Configure it and restart DropZone.",
    "encryption_key_empty": "DROPZONE_FEATURE_ENCRYPTION_KEY is empty. Configure it and restart DropZone.",
    "encryption_key_invalid": "DROPZONE_FEATURE_ENCRYPTION_KEY must be base64 for exactly 32 bytes. Correct it and restart DropZone.",
    "credential_decrypt_failed": "The saved API key could not be decrypted. Restore the original encryption key or replace the saved API key.",
}
SEALED_PREFIX = "aes-gcm:v1:"


class CredentialError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(CREDENTIAL_ERRORS[code])


def encryption_key() -> bytes:
    configured = settings.feature_encryption_key
    if configured is None:
        raise CredentialError("encryption_key_missing")
    value = configured.get_secret_value().strip()
    if not value:
        raise CredentialError("encryption_key_empty")
    try:
        if len(value) == 43 and "=" not in value:
            value += "="
        key = base64.b64decode(value, altchars=b"-_", validate=True)
    except ValueError:
        raise CredentialError("encryption_key_invalid") from None
    if len(key) != 32:
        raise CredentialError("encryption_key_invalid")
    return key


def _cipher(key: bytes, definition: FeatureDefinition, ref: str, nonce: bytes):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(f"{definition.id}:{ref}".encode())
    return cipher


def _unseal(value: str, definition: FeatureDefinition, ref: str) -> str:
    key = encryption_key()
    try:
        sealed = base64.b64decode(value.removeprefix(SEALED_PREFIX), validate=True)
        cipher = _cipher(key, definition, ref, sealed[:16])
        return cipher.decrypt_and_verify(sealed[32:], sealed[16:32]).decode("ascii")
    except ValueError:
        raise CredentialError("credential_decrypt_failed") from None


def write_credential(value: str, definition: FeatureDefinition, *, previously_encrypted: bool = False) -> str:
    ref = uuid4().hex
    path = _secret_path(ref)
    try:
        key = encryption_key()
    except CredentialError as error:
        # Keep existing VirusTotal installations usable without an encryption key.
        if definition.encrypt_credential or previously_encrypted or error.code == "encryption_key_invalid":
            raise
    else:
        nonce = os.urandom(16)
        cipher = _cipher(key, definition, ref, nonce)
        encrypted, tag = cipher.encrypt_and_digest(value.encode("ascii"))
        # JoeSandbox already writes bare base64. The marker distinguishes sealed
        # VirusTotal files from the legacy plaintext files in the same store.
        prefix = "" if definition.encrypt_credential else SEALED_PREFIX
        value = prefix + base64.b64encode(nonce + tag + encrypted).decode("ascii")
    path.parent.mkdir(mode=0o700, exist_ok=True)
    try:
        with open(path, "x", encoding="ascii", opener=lambda name, flags: os.open(name, flags, 0o600)) as output:
            output.write(value)
            output.flush()
            os.fsync(output.fileno())
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except OSError:
        path.unlink(missing_ok=True)
        raise
    return ref


def remove_credential(ref: str | None) -> None:
    if ref and ref != "removed":
        _secret_path(ref).unlink(missing_ok=True)


def cleanup_credentials(db: Session) -> None:
    directory = settings.storage_path / ".feature-secrets"
    if not directory.exists():
        return
    active_refs = set(db.scalars(select(FeatureSettings.credential_ref)))
    for path in directory.iterdir():
        if path.name not in active_refs and re.fullmatch(r"[0-9a-f]{32}", path.name):
            path.unlink(missing_ok=True)


def feature_state(db: Session, feature_id: str = VIRUSTOTAL) -> FeatureState:
    definition = FEATURES[feature_id]
    row = db.get(FeatureSettings, feature_id, populate_existing=True)
    defaults = definition.defaults()
    options = type(defaults).model_validate_json(row.options) if row else defaults
    enabled = row.enabled if row else definition.enabled_default()
    ref = row.credential_ref if row else None
    unavailable = False
    error_code = None
    encrypted = definition.encrypt_credential
    if ref == "removed":
        credential, source = "", "none"
    elif ref:
        try:
            credential = _secret_path(ref).read_text(encoding="ascii").strip()
            encrypted = encrypted or credential.startswith(SEALED_PREFIX)
            if encrypted:
                credential = _unseal(credential, definition, ref)
        except (OSError, ValueError) as error:
            error_code = error.code if isinstance(error, CredentialError) else None
            logger.warning(
                "feature=%s stage=credential_retrieval error=%s",
                definition.id, error_code or "credential_unavailable",
            )
            credential = ""
            unavailable = True
        source = "managed"
    else:
        credential = definition.environment_credential().get_secret_value().strip()
        source = "environment" if credential else "none"

    # Legacy results did not distinguish an admin probe from an acquisition.
    raw_result = row.connection_result if row else None
    result = raw_result.removeprefix("acquisition:") if raw_result and raw_result.startswith("acquisition:") else None
    recent = (
        row and row.connection_checked_at
        and utcnow() - row.connection_checked_at.replace(tzinfo=timezone.utc) < timedelta(minutes=1)
    )
    availability = "operational"
    if not enabled:
        availability = "disabled"
    elif unavailable:
        availability = "unavailable"
    elif not credential or result in {"invalid_credentials", "provider_permissions"}:
        availability = "unconfigured"
    elif recent and result in {"timeout", "provider_unreachable", "provider_response", "rate_limited", "quota_exhausted"}:
        availability = "unavailable"
    return FeatureState(
        definition, enabled, options, SecretStr(credential), source, availability,
        result, row.revision if row else None, unavailable, error_code, encrypted,
    )


def record_provider_health(db: Session, state: FeatureState, result: str) -> None:
    row = db.get(FeatureSettings, state.definition.id)
    if not row or row.revision != state.revision:
        return
    if result == "download_verified" and (row.connection_result or "").startswith("acquisition:"):
        # A concurrent provider failure can establish a newer cooldown.
        if row.connection_result != f"acquisition:{state.connection_result}":
            return
    row.connection_result = f"acquisition:{result}"
    row.connection_checked_at = utcnow()


def settings_row(db: Session, feature_id: str, enabled: bool, options: BaseModel) -> FeatureSettings:
    row = db.get(FeatureSettings, feature_id)
    if row is None:
        row = FeatureSettings(feature_id=feature_id)
        db.add(row)
    row.enabled = enabled
    row.options = options.model_dump_json()
    row.revision = uuid4().hex
    return row
