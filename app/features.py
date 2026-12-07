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
from Cryptodome.Hash import SHA256
from Cryptodome.Protocol.KDF import HKDF
from pydantic import BaseModel, Field, SecretStr, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import settings
from .models import FeatureSettings, utcnow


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


class JoeSandboxOptions(BaseModel):
    api_url: str = ""
    allow_anonymous: bool = False

    @field_validator("api_url")
    @classmethod
    def normalize_api_url(cls, value: str) -> str:
        from .joesandbox import https_url

        value = value.strip().rstrip("/")
        if value and (not https_url(value) or not value.endswith("/api")):
            raise ValueError("Enter an HTTPS JoeSandbox API URL ending in /api.")
        return value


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
JOESANDBOX = "joesandbox"
FEATURES = {
    JOESANDBOX: FeatureDefinition(
        JOESANDBOX,
        "JoeSandbox Submissions",
        "Submit files for analysis on your configured JoeSandbox service.",
        "A JoeSandbox API key for the configured service.",
        "components/joesandbox_options.html",
        JoeSandboxOptions,
        lambda: False,
        lambda: SecretStr(""),
        can_test=True,
        audited_toggles=(("allow_anonymous", "ANONYMOUS_ACCESS"),),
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


def _credential_cipher(ref: str, nonce: bytes | None = None):
    secret = settings.session_secret
    if secret == "CHANGE-ME-WITH-A-RANDOM-SECRET" or len(secret) < 32:
        raise ValueError("A strong session secret is required for JoeSandbox credential storage.")
    key = HKDF(secret.encode(), 32, bytes.fromhex(ref), SHA256, context=b"dropzone-feature-credential-v1")
    return AES.new(key, AES.MODE_GCM, nonce=nonce)


def _read_credential(ref: str, feature_id: str) -> str:
    value = _secret_path(ref).read_text(encoding="ascii").strip()
    if feature_id != JOESANDBOX:
        return value
    encrypted = base64.b64decode(value, validate=True)
    return _credential_cipher(ref, encrypted[:16]).decrypt_and_verify(
        encrypted[32:], encrypted[16:32],
    ).decode("ascii")


def write_credential(value: str, feature_id: str = VIRUSTOTAL) -> str:
    ref = uuid4().hex
    path = _secret_path(ref)
    if feature_id == JOESANDBOX:
        cipher = _credential_cipher(ref)
        encrypted, tag = cipher.encrypt_and_digest(value.encode("ascii"))
        value = base64.b64encode(cipher.nonce + tag + encrypted).decode("ascii")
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
    if ref == "removed":
        credential, source = "", "none"
    elif ref:
        try:
            credential = _read_credential(ref, feature_id)
        except (OSError, UnicodeError, ValueError) as error:
            logger.warning(
                "feature=%s stage=credential_retrieval error=credential_unavailable exception=%s",
                definition.id, type(error).__name__,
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
    elif (feature_id == JOESANDBOX and options.api_url not in settings.joesandbox_api_urls) or not credential or result in {"invalid_credentials", "provider_permissions"}:
        availability = "unconfigured"
    elif recent and result in {"timeout", "provider_unreachable", "provider_response", "rate_limited", "quota_exhausted"}:
        availability = "unavailable"
    return FeatureState(
        definition, enabled, options, SecretStr(credential), source, availability,
        result, row.revision if row else None, unavailable,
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
