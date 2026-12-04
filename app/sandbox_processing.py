"""Durable processing for explicitly registered sandbox adapters."""
import asyncio
import logging
from contextlib import asynccontextmanager
from datetime import timedelta, timezone
from inspect import iscoroutinefunction

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from . import sandbox_provider
from .access import get_permissions
from .config import settings
from .database import SessionLocal
from .features import feature_state
from .models import ApiToken, AuditEvent, PrivateFileShare, SandboxAnalysis, SandboxProcessingJob, SandboxRefreshLease, User, utcnow
from .sandbox import update_provider_status
from .sandbox_provider import APPROVED_PROCESSORS, JOE, PROVIDERS, JoeSandboxProcessor, NotDispatched, ProcessingRequest, ProcessingResult, ProviderError, resolve_processor
from .sandbox_requests import catalog_context, provider_readiness

logger = logging.getLogger("uvicorn.error.dropzone.sandbox")
DISPATCH_TIMEOUT = 15
MAX_ATTEMPTS = 3


def _record_state(db, job, analysis, state, code=None):
    job.state = state
    job.error_code = code
    db.add(AuditEvent(
        event_type="SANDBOX_PROCESSING", file_id=analysis.file_id,
        detail=f"analysis={analysis.id} provider={analysis.provider} state={state} "
               f"provider_analysis={analysis.provider_analysis_id or '-'} error={code or '-'}",
    ))


def _principal_allowed(db, job, analysis, feature):
    kind, _, principal = job.principal.partition(":")
    if kind == "user":
        user = db.get(User, int(principal))
        return bool(user and user.is_active and not user.must_change_password
                    and {"files", "sandbox_request"} <= get_permissions(db, user))
    if kind == "token":
        token = db.get(ApiToken, principal)
        return bool(token and token.is_active and {"files:read", "sandbox:request"} <= token.scope_set)
    if kind == "private-file" and principal == analysis.file_id:
        share = db.get(PrivateFileShare, analysis.file_id)
        return bool(feature.options.allow_anonymous_analysis and share and not share.revoked)
    return False


def _claim():
    with SessionLocal() as db:
        if db.get_bind().dialect.name != "sqlite":
            return None
        now = utcnow()
        states = ("queued", "processing") if APPROVED_PROCESSORS else ("processing",)
        if not db.scalar(select(SandboxProcessingJob.analysis_id).where(
            SandboxProcessingJob.state.in_(states), SandboxProcessingJob.available_at <= now,
        ).limit(1)):
            return None
        db.rollback()
        db.connection().exec_driver_sql("BEGIN IMMEDIATE")
        for job, analysis in db.execute(select(SandboxProcessingJob, SandboxAnalysis).join(
            SandboxAnalysis, SandboxAnalysis.id == SandboxProcessingJob.analysis_id,
        ).where(SandboxProcessingJob.state == "processing", SandboxProcessingJob.available_at <= now)):
            _record_state(db, job, analysis, "uncertain", "dispatch_interrupted")
        db.flush()
        candidates = db.execute(select(SandboxProcessingJob, SandboxAnalysis).join(
            SandboxAnalysis, SandboxAnalysis.id == SandboxProcessingJob.analysis_id,
        ).where(SandboxProcessingJob.state == "queued", SandboxProcessingJob.available_at <= now)
          .order_by(SandboxProcessingJob.available_at, SandboxProcessingJob.analysis_id))
        for job, analysis in candidates:
            if analysis.provider not in APPROVED_PROCESSORS:
                continue
            cooldown = db.get(SandboxRefreshLease, f"processing:{analysis.provider}")
            if cooldown and cooldown.available_at.replace(tzinfo=timezone.utc) > now:
                continue
            feature = feature_state(db, analysis.provider)
            readiness, environments = provider_readiness(db, analysis.provider, feature)
            if (not settings.sandbox_requests_allowed or not analysis.file_id
                or not _principal_allowed(db, job, analysis, feature)
                or readiness != "ready" or not any(item.id == analysis.platform for item in environments)
                or job.context != catalog_context(analysis.provider, feature.options.endpoint, feature.credential)):
                _record_state(db, job, analysis, "failed", "processing_authorization_unavailable")
                continue
            processor, _ = resolve_processor(analysis.provider, job.context)
            if processor is None:
                _record_state(db, job, analysis, "failed", "processing_authorization_unavailable")
                continue
            unresolved = db.scalar(select(SandboxProcessingJob.analysis_id).join(
                SandboxAnalysis, SandboxAnalysis.id == SandboxProcessingJob.analysis_id,
            ).where(
                SandboxProcessingJob.state.in_(("processing", "uncertain")),
                SandboxAnalysis.file_id == analysis.file_id,
                SandboxAnalysis.provider == analysis.provider,
                SandboxAnalysis.platform == analysis.platform,
            ).limit(1))
            if unresolved:
                _record_state(db, job, analysis, "failed", "prior_dispatch_unconfirmed")
                continue
            job.attempts += 1
            job.available_at = now + timedelta(seconds=DISPATCH_TIMEOUT + 15)
            _record_state(db, job, analysis, "processing")
            request = ProcessingRequest(analysis.id, analysis.file_id, analysis.platform)
            attempt = job.attempts
            db.commit()
            return processor, request, attempt
        db.commit()
        return None


async def process_next_request() -> bool:
    claim = _claim()
    if claim is None:
        return False
    processor, request, attempt = claim
    result = None
    rejected = None
    try:
        result = await asyncio.wait_for(processor.process(request), timeout=DISPATCH_TIMEOUT)
    except NotDispatched as error:
        rejected = error
    except Exception as error:
        logger.warning("sandbox dispatch outcome uncertain analysis=%s error_type=%s",
                       request.request_id, type(error).__name__)

    with SessionLocal() as db:
        db.connection().exec_driver_sql("BEGIN IMMEDIATE")
        job = db.get(SandboxProcessingJob, request.request_id)
        analysis = db.get(SandboxAnalysis, request.request_id)
        if not analysis or not job or job.state != "processing" or job.attempts != attempt:
            return True
        if rejected is not None:
            delay = rejected.retry_after
            if type(delay) is int and delay >= 0:
                # Honor the requested delay. Very long limits require operator review.
                until = utcnow() + timedelta(seconds=max(60, min(delay, 86400)))
                db.merge(SandboxRefreshLease(
                    resource=f"processing:{analysis.provider}", lease_id=analysis.id, available_at=until,
                ))
                if attempt < MAX_ATTEMPTS and delay <= 86400:
                    job.available_at = until
                    _record_state(db, job, analysis, "queued", "provider_rate_limited")
                else:
                    _record_state(db, job, analysis, "failed", "provider_rate_limited")
            else:
                _record_state(db, job, analysis, "failed", "not_dispatched")
        else:
            provider = PROVIDERS[analysis.provider]
            external_id = (provider.report_reference(result.provider_analysis_id)
                           if isinstance(result, ProcessingResult) and isinstance(result.provider_analysis_id, str)
                           else None)
            status = result.status if isinstance(result, ProcessingResult) else None
            duplicate = external_id and db.scalar(select(SandboxAnalysis.id).where(
                SandboxAnalysis.provider == analysis.provider, SandboxAnalysis.provider_analysis_id == external_id,
            ).limit(1))
            if not external_id or duplicate or not isinstance(status, str) or analysis.provider_analysis_id:
                _record_state(db, job, analysis, "uncertain", "dispatch_outcome_unknown")
            else:
                try:
                    update_provider_status(analysis, status, db=db)
                except ValueError:
                    _record_state(db, job, analysis, "uncertain", "dispatch_outcome_unknown")
                else:
                    analysis.provider_analysis_id = external_id
                    _record_state(db, job, analysis, "linked")
        db.commit()
    return True


async def _worker(stop: asyncio.Event):
    while not stop.is_set():
        try:
            if await process_next_request():
                continue
        except SQLAlchemyError:
            logger.warning("sandbox processing database operation temporarily unavailable")
        try:
            await asyncio.wait_for(stop.wait(), timeout=1)
        except TimeoutError:
            pass


@asynccontextmanager
async def sandbox_worker():
    stop = asyncio.Event()
    async with asyncio.TaskGroup() as workers:
        workers.create_task(_worker(stop))
        try:
            yield
        finally:
            stop.set()


@asynccontextmanager
async def registered_sandbox_processors():
    """Register reviewed operations for this worker lifespan."""
    operation = sandbox_provider.REVIEWED_JOE_SUBMISSION
    processor = None
    if operation is not None:
        approval = getattr(operation, "approved_for", None)
        if (getattr(operation, "provider_id", None) != JOE or not callable(approval)
            or iscoroutinefunction(approval) or not iscoroutinefunction(getattr(operation, "submit", None))):
            logger.warning("sandbox submission registration rejected provider=%s reason=invalid_operation", JOE)
        elif JOE in APPROVED_PROCESSORS:
            logger.warning("sandbox submission registration rejected provider=%s reason=duplicate", JOE)
        elif settings.sandbox_requests_allowed:
            with SessionLocal() as db:
                feature = feature_state(db, JOE)
                if feature.operational and db.get_bind().dialect.name == "sqlite":
                    try:
                        PROVIDERS[JOE].validate_configuration(feature.options)
                        context = catalog_context(JOE, feature.options.endpoint, feature.credential)
                        candidate = JoeSandboxProcessor(operation, feature.options, feature.credential, context)
                        if candidate.approved_for(context):
                            APPROVED_PROCESSORS[JOE] = processor = candidate
                        else:
                            logger.info("sandbox submission registration declined provider=%s", JOE)
                    except ProviderError as error:
                        logger.warning("sandbox submission registration unavailable provider=%s code=%s", JOE, error.code)
                    except Exception:
                        logger.warning("sandbox submission registration approval failed provider=%s", JOE)
    try:
        yield
    finally:
        if processor is not None and APPROVED_PROCESSORS.get(JOE) is processor:
            del APPROVED_PROCESSORS[JOE]
