import asyncio
import fcntl
import logging
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .access import has_feature
from .config import settings
from .database import SessionLocal
from .features import FeatureState, cleanup_credentials, feature_state, record_provider_health
from .ingestion import get_application_settings, register_upload
from .models import AcquisitionJob, AnonymousAcquisition, ApiToken, AuditEvent, StoredFile, User, utcnow
from .storage import UploadHashMismatch, UploadTooLarge, resolve_storage_file, save_upload
from .virustotal import (
    AcquisitionError,
    acquire_virustotal,
    check_available,
    normalize_hash,
)


ACTIVE = ("pending", "in_progress")
PROVIDERS = {"virustotal": acquire_virustotal}
logger = logging.getLogger("uvicorn.error.dropzone.acquisition")


@dataclass(frozen=True)
class AcquisitionOwner:
    user_id: int | None
    username: str
    token_id: str | None = None
    session_digest: str | None = None


def _ownership(owner: AcquisitionOwner):
    if owner.session_digest:
        return AcquisitionJob.id.in_(
            select(AnonymousAcquisition.job_id).where(AnonymousAcquisition.session_digest == owner.session_digest)
        )
    return AcquisitionJob.user_id == owner.user_id


def _anonymous_capacity(db: Session, source_ip: str | None, options, active) -> None:
    if not source_ip:
        raise AcquisitionError("permission_denied")
    recent = select(AnonymousAcquisition).where(
        AnonymousAcquisition.created_at >= utcnow() - timedelta(hours=1),
    )
    def count(query):
        return db.scalar(select(func.count()).select_from(query.subquery()))

    if (
        count(recent) >= options.anonymous_global_per_hour
        or count(recent.where(AnonymousAcquisition.client_address == source_ip)) >= options.anonymous_per_hour
    ):
        raise AcquisitionError("anonymous_rate_limited")

    anonymous_jobs = select(AnonymousAcquisition.job_id)
    if count(active.where(AcquisitionJob.id.in_(anonymous_jobs))) >= max(1, options.queue_limit // 2):
        raise AcquisitionError("queue_full")
    if db.scalar(active.where(AcquisitionJob.id.in_(
        select(AnonymousAcquisition.job_id).where(AnonymousAcquisition.client_address == source_ip)
    )).limit(1)):
        raise AcquisitionError("user_busy")


def _audit(db: Session, job: AcquisitionJob, event: str, outcome: str) -> None:
    origin = "api" if job.token_id else ("anonymous" if job.username == "anonymous" and job.user_id is None else "web")
    db.add(AuditEvent(
        event_type=f"ACQUISITION_{event}",
        username=job.username,
        source_ip=job.source_ip,
        file_id=job.file_id,
        detail=f"origin={origin} source={job.provider} hash={job.requested_hash} job={job.id} outcome={outcome}",
    ))


def owned_job(db: Session, owner: AcquisitionOwner, job_id: str) -> AcquisitionJob | None:
    return db.scalar(select(AcquisitionJob).where(
        AcquisitionJob.id == job_id,
        _ownership(owner),
        AcquisitionJob.token_id == owner.token_id,
    ))


def enqueue(
    db: Session, owner: AcquisitionOwner, provider: str, value: str, source_ip: str | None,
) -> AcquisitionJob:
    if provider not in PROVIDERS:
        raise AcquisitionError("unsupported_provider")
    kind, digest = normalize_hash(value)
    state = feature_state(db, provider)
    check_available(state)
    if owner.session_digest and not state.options.allow_anonymous:
        raise AcquisitionError("permission_denied")
    # Requests and worker claims run on the single service event loop. Keep
    # the capacity check and commit synchronous so they cannot interleave.
    active = select(AcquisitionJob).where(AcquisitionJob.status.in_(ACTIVE))
    existing = db.scalar(active.where(_ownership(owner)))
    if existing:
        if (
            existing.token_id == owner.token_id
            and existing.provider == provider
            and existing.requested_hash == digest
        ):
            return existing
        raise AcquisitionError("user_busy")
    if db.scalar(select(func.count()).select_from(active.subquery())) >= state.options.queue_limit:
        raise AcquisitionError("queue_full")

    if owner.session_digest:
        _anonymous_capacity(db, source_ip, state.options, active)

    config = get_application_settings(db)
    job = AcquisitionJob(
        provider=provider, requested_hash=digest, hash_type=kind,
        user_id=owner.user_id, username=owner.username, token_id=owner.token_id, source_ip=source_ip,
    )
    db.add(job)
    db.flush()
    if owner.session_digest:
        db.add(AnonymousAcquisition(
            job_id=job.id, session_digest=owner.session_digest, client_address=source_ip,
        ))
    _audit(db, job, "REQUESTED", "pending")

    # Restrict reuse to files already acquired by the exact same principal.
    # Local uploads have no ownership information, so they are excluded.
    expected_password = config.archive_password if config.protect_uploads else None
    previous = db.execute(
        select(AcquisitionJob, StoredFile)
        .join(StoredFile, StoredFile.id == AcquisitionJob.file_id)
        .where(
            AcquisitionJob.status == "completed",
            AcquisitionJob.provider == provider,
            _ownership(owner),
            AcquisitionJob.token_id == owner.token_id,
            getattr(StoredFile, kind) == digest,
            StoredFile.size <= state.options.effective_max_bytes,
            StoredFile.is_archived == config.protect_uploads,
            StoredFile.archive_password == expected_password,
        )
        .order_by(AcquisitionJob.finished_at.desc())
        .limit(1)
    ).first()
    if previous and resolve_storage_file(previous[1].stored_filename).is_file():
        prior_job, stored = previous
        job.file_id = stored.id
        job.provider_reference = prior_job.provider_reference
        job.status = "completed"
        job.finished_at = utcnow()
        _audit(db, job, "REUSED", "completed")
    db.commit()
    return job


def _fail(db: Session, job: AcquisitionJob, code: str) -> None:
    job.status = "failed"
    job.error_code = code
    job.finished_at = utcnow()
    _audit(db, job, "FAILED", code)
    db.commit()


def _cleanup(job_id: str) -> None:
    for name in (f".{job_id}.incoming", f"{job_id}.sample", f"{job_id}.zip"):
        resolve_storage_file(name).unlink(missing_ok=True)


def _authorized(db: Session, job: AcquisitionJob) -> bool:
    if db.get(AnonymousAcquisition, job.id) is not None:
        return True
    user = db.get(User, job.user_id) if job.user_id is not None else None
    if not user or not user.is_active or user.must_change_password or not has_feature(db, user, "acquire"):
        return False
    if job.token_id:
        token = db.get(ApiToken, job.token_id)
        return bool(token and token.is_active and "files:acquire" in token.scope_set)
    return has_feature(db, user, "upload")


def _claim() -> str | None:
    with SessionLocal() as db:
        running = select(AcquisitionJob.requested_hash).where(AcquisitionJob.status == "in_progress")
        job = db.scalar(
            select(AcquisitionJob).where(
                AcquisitionJob.status == "pending", AcquisitionJob.requested_hash.not_in(running),
            ).order_by(AcquisitionJob.user_id.is_(None), AcquisitionJob.created_at, AcquisitionJob.id).limit(1)
        )
        if job is None:
            return None
        state = feature_state(db, job.provider)
        if db.scalar(select(func.count()).select_from(running.subquery())) >= state.options.concurrency:
            return None
        job.status = "in_progress"
        db.commit()
        return job.id


async def _process(job_id: str) -> None:
    state = None
    digest = "-"
    stage = "configuration"
    reason = "-"
    try:
        with SessionLocal() as db:
            job = db.get(AcquisitionJob, job_id)
            digest = job.requested_hash
            if not _authorized(db, job):
                raise AcquisitionError("permission_denied")
            state = feature_state(db, job.provider)
            check_available(state)
            if db.get(AnonymousAcquisition, job.id) is not None and not state.options.allow_anonymous:
                raise AcquisitionError("permission_denied")
            config = get_application_settings(db)
            protect, password = config.protect_uploads, config.archive_password

        logger.info("acquisition job=%s hash=%s stage=configuration credential_source=%s", job_id, digest, state.credential_source)
        stage = "provider"
        async with PROVIDERS[job.provider](job.hash_type, digest, state, job_id=job_id) as (upload, reference):
            stage = "ingestion"
            hashes = {job.hash_type: job.requested_hash, "sha256": reference}
            saved = await save_upload(
                upload, protect_with_password=protect, archive_password=password,
                expected_hashes=hashes, max_bytes=state.options.effective_max_bytes, upload_id=job_id,
            )

        logger.info("acquisition job=%s hash=%s stage=verification outcome=verified", job_id, digest)
        stage = "registration"
        with SessionLocal() as db:
            current = db.get(AcquisitionJob, job_id)
            if not _authorized(db, current):
                raise AcquisitionError("permission_denied")
            record = register_upload(db, saved)
            current.file_id = record.id
            current.provider_reference = reference
            current.status = "completed"
            current.finished_at = utcnow()
            _audit(db, current, "COMPLETED", "completed")
            if state.credential_source == "managed":
                record_provider_health(db, state, "download_verified")
            db.commit()
        logger.info("acquisition job=%s hash=%s stage=registration outcome=completed", job_id, digest)
        return
    except AcquisitionError as exc:
        code, reason, exception = exc.code, exc.reason, type(exc).__name__
        if code == "credential_unavailable":
            stage = "credential_retrieval"
    except UploadTooLarge as exc:
        code, exception = "too_large", type(exc).__name__
    except UploadHashMismatch as exc:
        code, stage, exception = "hash_mismatch", "verification", type(exc).__name__
    except Exception as exc:
        code, exception = "ingestion_failed", type(exc).__name__
        if stage == "provider" and isinstance(exc, OSError):
            stage = "staging_storage"
    logger.warning(
        "acquisition job=%s hash=%s stage=%s error=%s reason=%s exception=%s",
        job_id, digest, stage, code, reason, exception,
    )
    _finish_failed(job_id, code, state)


def _finish_failed(job_id: str, code: str, state: FeatureState | None) -> None:
    with SessionLocal() as db:
        job = db.get(AcquisitionJob, job_id)
        if job.status != "completed":
            if state and state.operational and code in {
                "invalid_credentials", "provider_permissions", "rate_limited", "quota_exhausted", "provider_unreachable", "timeout",
            }:
                record_provider_health(db, state, code)
            try:
                _cleanup(job_id)
            except OSError as error:
                logger.error("acquisition job=%s stage=cleanup exception=%s", job_id, type(error).__name__)
            _fail(db, job, code)


def _recover() -> None:
    with SessionLocal() as db:
        for job in db.scalars(select(AcquisitionJob).where(AcquisitionJob.status == "in_progress")).all():
            _cleanup(job.id)
            _fail(db, job, "interrupted")

        cleanup_credentials(db)


async def _worker(stop: asyncio.Event) -> None:
    async with asyncio.TaskGroup() as jobs:
        while not stop.is_set():
            while job_id := _claim():
                jobs.create_task(_process(job_id))
            await asyncio.sleep(0.25)


@asynccontextmanager
async def acquisition_workers():
    # The systemd deployment uses one Uvicorn process. The advisory lock
    # prevents a second worker process from recovering or claiming its jobs.
    with (settings.storage_path / ".acquisition.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _recover()
        stop = asyncio.Event()
        async with asyncio.TaskGroup() as workers:
            workers.create_task(_worker(stop))
            try:
                yield
            finally:
                stop.set()
