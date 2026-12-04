from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class StoredFile(Base):
    __tablename__ = "files"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid4())
    )
    original_filename: Mapped[str] = mapped_column(String(1024), nullable=False)
    stored_filename: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    content_type: Mapped[str | None] = mapped_column(String(255), nullable=True)

    size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    md5: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    sha1: Mapped[str] = mapped_column(String(40), index=True, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=False)

    download_token: Mapped[str] = mapped_column(
        String(128), unique=True, index=True, nullable=False
    )
    is_archived: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    archive_password: Mapped[str | None] = mapped_column(String(255), nullable=True)
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class ApplicationSettings(Base):
    __tablename__ = "application_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    protect_uploads: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    archive_password: Mapped[str] = mapped_column(String(255), default="infected", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class Role(Base):
    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    permissions: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_system: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    @property
    def permission_set(self) -> set[str]:
        from .rbac import permissions_from_string
        return permissions_from_string(self.permissions)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False)
    role_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("roles.id"), nullable=True, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    username: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    file_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("files.id", ondelete="SET NULL"), nullable=True
    )
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False, index=True
    )


class Paste(Base):
    __tablename__ = "pastes"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid4())
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False, default="Untitled")
    syntax: Mapped[str] = mapped_column(String(64), nullable=False, default="text")
    content: Mapped[str] = mapped_column(Text, nullable=False)
    size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    public_token: Mapped[str] = mapped_column(
        String(128), unique=True, index=True, nullable=False
    )
    created_by: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False, index=True
    )


class ApiToken(Base):
    __tablename__ = "api_tokens"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid4())
    )
    label: Mapped[str] = mapped_column(String(128), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    token_prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    scopes: Mapped[str] = mapped_column(String(512), nullable=False)
    created_by: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False, index=True
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    @property
    def scope_set(self) -> set[str]:
        return {scope for scope in self.scopes.split(",") if scope}

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None


class AcquisitionTokenOwner(Base):
    __tablename__ = "acquisition_token_owners"

    token_id: Mapped[str] = mapped_column(ForeignKey("api_tokens.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)


class AcquisitionJob(Base):
    __tablename__ = "acquisition_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    requested_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    hash_type: Mapped[str] = mapped_column(String(8), nullable=False)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    username: Mapped[str] = mapped_column(String(128), nullable=False)
    token_id: Mapped[str | None] = mapped_column(ForeignKey("api_tokens.id"), index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), index=True, nullable=False, default="pending")
    error_code: Mapped[str | None] = mapped_column(String(64))
    file_id: Mapped[str | None] = mapped_column(ForeignKey("files.id", ondelete="SET NULL"), index=True)
    provider_reference: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class FeatureSettings(Base):
    __tablename__ = "feature_settings"

    feature_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False)
    options: Mapped[str] = mapped_column(Text, nullable=False)
    credential_ref: Mapped[str | None] = mapped_column(String(32))
    connection_result: Mapped[str | None] = mapped_column(String(64))
    connection_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revision: Mapped[str] = mapped_column(String(32), nullable=False)


class AnonymousAcquisition(Base):
    __tablename__ = "anonymous_acquisitions"

    job_id: Mapped[str] = mapped_column(ForeignKey("acquisition_jobs.id", ondelete="CASCADE"), primary_key=True)
    session_digest: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    client_address: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, default=utcnow, nullable=False)


class SandboxAnalysis(Base):
    __tablename__ = "sandbox_analyses"
    __table_args__ = (
        CheckConstraint("status IN ('requested', 'queued', 'running', 'completed', 'failed', 'cancelled', 'unknown')",
                        name="sandbox_analysis_status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    file_id: Mapped[str | None] = mapped_column(ForeignKey("files.id", ondelete="SET NULL"), index=True)
    provider: Mapped[str] = mapped_column(String(64), index=True)
    platform: Mapped[str] = mapped_column(String(128), index=True)
    provider_analysis_id: Mapped[str | None] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    requested_by: Mapped[str] = mapped_column(String(128))
    requester_type: Mapped[str] = mapped_column(String(16), default="user")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    report_reference: Mapped[str | None] = mapped_column(String(128))
    error_code: Mapped[str | None] = mapped_column(String(64))
    error_message: Mapped[str | None] = mapped_column(String(255))
    external_case_id: Mapped[str | None] = mapped_column(String(128))
    processing_job: Mapped["SandboxProcessingJob | None"] = relationship()
    status_sync: Mapped["SandboxStatusSync | None"] = relationship()


class SandboxDiscovery(Base):
    __tablename__ = "sandbox_discovery"

    provider: Mapped[str] = mapped_column(String(64), primary_key=True)
    revision: Mapped[str] = mapped_column(String(32))
    platforms: Mapped[str | None] = mapped_column(Text)


class SandboxEnvironmentCatalog(Base):
    __tablename__ = "sandbox_environment_catalogs"

    context: Mapped[str] = mapped_column(String(64), primary_key=True)
    provider: Mapped[str] = mapped_column(String(64), index=True)
    environments: Mapped[str | None] = mapped_column(Text)
    authenticated: Mapped[bool] = mapped_column(Boolean)
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class SandboxRequestReceipt(Base):
    __tablename__ = "sandbox_request_receipts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    analysis_id: Mapped[str] = mapped_column(ForeignKey("sandbox_analyses.id", ondelete="CASCADE"))
    payload_digest: Mapped[str] = mapped_column(String(64))


class PrivateFileShare(Base):
    __tablename__ = "private_file_shares"

    file_id: Mapped[str] = mapped_column(ForeignKey("files.id", ondelete="CASCADE"), primary_key=True)
    nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class SandboxRefreshLease(Base):
    __tablename__ = "sandbox_refresh_leases"

    resource: Mapped[str] = mapped_column(String(80), primary_key=True)
    lease_id: Mapped[str] = mapped_column(String(36))
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class SandboxProcessingJob(Base):
    __tablename__ = "sandbox_processing_jobs"

    analysis_id: Mapped[str] = mapped_column(ForeignKey("sandbox_analyses.id", ondelete="CASCADE"), primary_key=True)
    context: Mapped[str] = mapped_column(String(64))
    principal: Mapped[str] = mapped_column(String(80))
    state: Mapped[str] = mapped_column(String(16), index=True, default="queued")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    error_code: Mapped[str | None] = mapped_column(String(64))


class SandboxStatusSync(Base):
    __tablename__ = "sandbox_status_sync"

    analysis_id: Mapped[str] = mapped_column(ForeignKey("sandbox_analyses.id", ondelete="CASCADE"), primary_key=True)
    synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    provider_status: Mapped[str | None] = mapped_column(String(32))
    report_available: Mapped[bool | None] = mapped_column(Boolean)
    error_code: Mapped[str | None] = mapped_column(String(64))


class SandboxDiscoveryDiagnostic(Base):
    __tablename__ = "sandbox_discovery_diagnostics"

    context: Mapped[str] = mapped_column(String(64), primary_key=True)
    code: Mapped[str] = mapped_column(String(64))
