"""Controlled refresh of already-linked analyses through approved read-only adapters."""
import asyncio
import logging
from datetime import timedelta, timezone
from uuid import uuid4

from fastapi import HTTPException

from .features import feature_state
from .models import AuditEvent, SandboxAnalysis, SandboxRefreshLease, SandboxStatusSync, utcnow
from .sandbox import TERMINAL, update_provider_status
from .sandbox_provider import APPROVED_STATUS_READERS, PROVIDERS, AnalysisObservation, JoeStatusReader, ProviderError
from .sandbox_requests import catalog_context

logger = logging.getLogger("uvicorn.error.dropzone.sandbox")

LEASE_SECONDS = 30
ANALYSIS_COOLDOWN = 30
PROVIDER_COOLDOWN = 2


def _failure(status: int, code: str, message: str, retry: int | None = None) -> HTTPException:
    headers = {"Retry-After": str(retry)} if retry else None
    return HTTPException(status, detail={"code": code, "message": message}, headers=headers)


def _lock(db):
    if db.get_bind().dialect.name == "sqlite":
        db.connection().exec_driver_sql("BEGIN IMMEDIATE")


async def refresh_analysis(db, analysis_id: str, *, reports: bool = False) -> SandboxAnalysis:
    """Claim a short, persistent lease before any provider operation."""
    db.commit()
    _lock(db)
    record = db.get(SandboxAnalysis, analysis_id, populate_existing=True)
    if record is None:
        raise _failure(404, "analysis_not_found", "Sandbox analysis not found.")
    if not record.provider_analysis_id:
        raise _failure(409, "analysis_not_linked", "This local request has no provider analysis ID.")
    provider_id = record.provider
    external_id = record.provider_analysis_id
    reader = APPROVED_STATUS_READERS.get(provider_id)
    provider = PROVIDERS.get(provider_id)
    if reader is None or provider is None:
        raise _failure(503, "status_reader_unavailable", "No approved provider status reader is configured.")
    state = feature_state(db, provider_id)
    if not state.operational:
        raise _failure(409, "provider_unavailable", "The provider is currently unavailable.")
    report_only = isinstance(reader, JoeStatusReader) and record.status == "completed"
    report_check_allowed = reports and reader.report_references and record.status == "completed"
    if report_only and provider.report_reference(record.report_reference):
        report_check_allowed = False
    if record.status in TERMINAL and not report_check_allowed:
        raise _failure(409, "terminal_analysis", "Status synchronization is complete for this analysis.")
    if isinstance(reader, JoeStatusReader):
        job = record.processing_job
        if not job or job.state != "linked" or job.context != catalog_context(provider_id, state.options.endpoint, state.credential):
            raise _failure(409, "provider_link_unverified", "This analysis is not linked to the active provider configuration.")
    try:
        provider.validate_configuration(state.options)
    except ProviderError:
        raise _failure(409, "provider_unavailable", "The provider is currently unavailable.") from None

    resources = (f"provider:{provider_id}", f"analysis:{analysis_id}")
    lease_id = str(uuid4())
    now = utcnow()
    for resource in resources:
        lease = db.get(SandboxRefreshLease, resource)
        if lease and lease.available_at.replace(tzinfo=timezone.utc) > now:
            wait = lease.available_at.replace(tzinfo=timezone.utc) - now
            raise _failure(429, "refresh_cooldown", "A refresh is in progress or was just attempted.",
                           max(1, int(wait.total_seconds()) + 1))
        db.merge(SandboxRefreshLease(
            resource=resource, lease_id=lease_id, available_at=now + timedelta(seconds=LEASE_SECONDS),
        ))
    db.commit()

    failure = None
    observation = None
    provider_delay = PROVIDER_COOLDOWN
    try:
        read = reader.read_report if report_only else reader.read_status
        observation = await asyncio.wait_for(read(state.options, state.credential, external_id), timeout=10)
    except ProviderError as exc:
        if exc.code == "rate_limited":
            provider_delay = max(60, exc.retry_after or 0)
            failure = _failure(429, "provider_rate_limited", "The provider rate limited status refresh.", provider_delay)
        elif exc.code == "report_unverified":
            failure = _failure(503, "report_unverified", "JoeSandbox did not confirm report availability.")
        else:
            failure = _failure(503, "refresh_unavailable", "Provider status is temporarily unavailable.")
    except TimeoutError:
        failure = _failure(503, "refresh_unavailable", "Provider status refresh timed out.")
    except Exception as exc:
        logger.warning("sandbox status refresh unavailable provider=%s analysis=%s error_type=%s",
                       provider_id, analysis_id, type(exc).__name__)
        failure = _failure(503, "refresh_unavailable", "Provider status is temporarily unavailable.")
    if failure is None and (
        not isinstance(observation, AnalysisObservation)
        or not isinstance(observation.status, str)
        or (observation.report_available is not None and type(observation.report_available) is not bool)
        or (observation.report_reference is not None and not isinstance(observation.report_reference, str))
    ):
        failure = _failure(503, "invalid_provider_status", "The provider returned an invalid status response.")

    _lock(db)
    leases = [db.get(SandboxRefreshLease, item, populate_existing=True) for item in resources]
    if any(lease is None or lease.lease_id != lease_id for lease in leases):
        raise _failure(409, "refresh_superseded", "This refresh was superseded.")
    now = utcnow()
    leases[0].available_at = now + timedelta(seconds=provider_delay)
    leases[1].available_at = now + timedelta(seconds=ANALYSIS_COOLDOWN)
    current = db.get(SandboxAnalysis, analysis_id, populate_existing=True)
    if not current or current.provider != provider_id or current.provider_analysis_id != external_id:
        failure = _failure(409, "analysis_changed", "The analysis changed before refresh completed.")
    else:
        sync = db.get(SandboxStatusSync, analysis_id)
        if sync is None:
            sync = SandboxStatusSync(analysis_id=analysis_id)
            db.add(sync)
        if failure is None and isinstance(reader, JoeStatusReader):
            active = feature_state(db, provider_id)
            job = current.processing_job
            if (not active.operational or not job or job.state != "linked" or
                job.context != catalog_context(provider_id, active.options.endpoint, active.credential)):
                failure = _failure(409, "provider_link_unverified", "The active provider configuration changed.")
    if failure is None:
        try:
            update_provider_status(current, observation.status, db=db)
        except ValueError:
            failure = _failure(409, "invalid_provider_transition", "The provider returned an inconsistent status.")
        if failure is None:
            normalized = provider.normalize_status(observation.status)
            if not report_only:
                sync.synced_at = now
                sync.provider_status = next((label for label in (
                    "requested", "queued", "pending", "running", "finished", "completed", "failed", "error",
                    "cancelled", "canceled",
                ) if observation.status.strip().lower() == label), normalized)
            if reports and current.status == "completed" and reader.report_references:
                if observation.report_available is False:
                    current.report_reference = None
                    sync.report_available = False
                elif observation.report_reference is not None:
                    reference = provider.report_reference(observation.report_reference)
                    if reference:
                        current.report_reference = reference
                        sync.report_available = True
            db.add(AuditEvent(event_type="SANDBOX_STATUS_SYNCHRONIZED", file_id=current.file_id,
                              detail=f"analysis={analysis_id} status={normalized} report_available={bool(current.report_reference)}"))
    if current and current.provider == provider_id and current.provider_analysis_id == external_id:
        sync.error_code = failure.detail["code"] if failure else None
        if failure:
            db.add(AuditEvent(event_type="SANDBOX_STATUS_SYNC_FAILED", file_id=current.file_id,
                              detail=f"analysis={analysis_id} error={sync.error_code}"))
    db.commit()
    if current:
        db.expire(current, ["status_sync"])
    if failure:
        raise failure
    return current
