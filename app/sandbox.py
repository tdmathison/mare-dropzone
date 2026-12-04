"""Shared read model for the sandbox dashboard and API."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel

from sqlalchemy import func, or_, select
from sqlalchemy.orm import selectinload

from . import sandbox_provider
from .config import settings
from .features import feature_state
from .models import AuditEvent, FeatureSettings, SandboxAnalysis, StoredFile, utcnow
from .sandbox_provider import APPROVED_STATUS_READERS, Discovery, Environment, JoeStatusReader, PROVIDERS, ProviderError, resolve_processor
from .sandbox_requests import catalog_context, get_catalog, provider_readiness

STATUS = ("requested", "queued", "running", "completed", "failed", "cancelled", "unknown")
TRANSITIONS = {
    "requested": {"queued", "running", "completed", "failed", "cancelled", "unknown"},
    "queued": {"running", "completed", "failed", "cancelled", "unknown"},
    "running": {"completed", "failed", "cancelled", "unknown"},
    "unknown": {"queued", "running", "completed", "failed", "cancelled"},
}
TERMINAL = {"completed", "failed", "cancelled"}


class AnalysisResponse(BaseModel):
    id: str
    request_id: str
    processing_state: Literal["local", "queued", "processing", "linked", "failed", "uncertain"]
    processing_error: str | None
    last_synced_at: datetime | None
    provider_status: str | None
    sync_error: str | None
    file_id: str | None
    filename: str | None
    provider: str
    provider_analysis_id: str | None
    platform: str
    environment_id: str
    status: Literal["requested", "queued", "running", "completed", "failed", "cancelled", "unknown"]
    requested_by: str
    requester_type: str
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None
    report_reference: str | None
    report_state: Literal["pending", "available", "unavailable", "restricted", "unknown"]
    refresh_available: bool
    error_code: str | None
    error_message: str | None
    external_case_id: str | None


class AnalysisConfirmation(AnalysisResponse):
    confirmation: Literal["accepted_local"]
    external_submission: bool
    location: str | None


class AnalysisPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[AnalysisResponse]


class ProviderCapabilities(BaseModel):
    authentication_verified: bool
    platform_discovery_verified: bool
    submission_entitlement: Literal["unverified", "approved"]
    sample_submission: bool
    cancellation: bool


class ProviderReadiness(BaseModel):
    enabled: bool
    credential_configured: bool
    authentication_verified: bool
    environment_discovery_ready: bool
    default_environment_valid: bool | None
    local_requests_available: bool
    provider_analysis_available: bool
    submission_provider_registered: bool
    submission_provider_approved: bool
    anonymous_requests_available: bool
    last_verified_connection_at: datetime | None
    status_retrieval_available: bool
    report_reference_retrieval_available: bool
    code: str


class ProviderDescription(BaseModel):
    id: str
    name: str
    configured: bool
    default_platform: str | None
    capabilities: ProviderCapabilities
    platforms: list[str]
    default_environment: str | None
    environments: list[Environment]
    catalog_state: str
    discovered_at: datetime | None
    readiness: ProviderReadiness


class ProviderCatalog(BaseModel):
    items: list[ProviderDescription]


def update_provider_status(record: SandboxAnalysis, provider_status: str, *, db=None) -> None:
    """Apply a status read from an authoritative provider response."""
    status = PROVIDERS[record.provider].normalize_status(provider_status)
    if status == record.status:
        return
    if status not in TRANSITIONS.get(record.status, set()):
        raise ValueError("Invalid analysis status transition")
    previous = record.status
    record.status = status
    record.updated_at = utcnow()
    if status == "failed":
        record.error_code = "provider_failed"
        record.error_message = "The provider reported that the analysis failed."
    if status in TERMINAL:
        record.completed_at = record.updated_at
    if db is not None:
        db.add(AuditEvent(
            event_type="SANDBOX_ANALYSIS_STATUS", file_id=record.file_id,
            detail=f"analysis={record.id} provider={record.provider} from={previous} to={status}",
        ))


def sandbox_enabled(db) -> bool:
    # Nav visibility depends on the toggle and does not need to read secrets.
    return bool(db.scalar(select(FeatureSettings.feature_id).where(
        FeatureSettings.feature_id.in_(PROVIDERS), FeatureSettings.enabled.is_(True),
    ).limit(1)))


def provider_catalog(db, *, include_disabled: bool = False, processor_diagnostics: bool = False) -> list[dict]:
    providers = []
    for provider in PROVIDERS.values():
        state = feature_state(db, provider.id)
        if not state.enabled and not include_disabled:
            continue
        freshness, environments, discovered_at, verified = get_catalog(
            db, provider.id, state.options, state.credential,
        )
        platforms = [item.id for item in environments]
        readiness, ready_environments = provider_readiness(db, provider.id, state)
        last_verified_connection = discovered_at if verified else None
        verified = verified and readiness != "invalid_credentials"
        reader = APPROVED_STATUS_READERS.get(provider.id)
        default = state.options.default_platform
        context = None
        if state.configured and db.get_bind().dialect.name == "sqlite":
            try:
                provider.validate_configuration(state.options)
            except ProviderError:
                pass
            else:
                context = catalog_context(provider.id, state.options.endpoint, state.credential)
        processor, registration = resolve_processor(provider.id, context)
        approved = processor is not None
        local = settings.sandbox_requests_allowed and readiness == "ready"
        default_valid = any(item.id == default for item in ready_environments) if default else None
        capabilities = Discovery(verified, environments if freshness in {"fresh", "stale"} else None).capabilities()
        capabilities.update(submission_entitlement="approved" if approved else "unverified",
                            sample_submission=local and approved)
        operation_code = readiness
        if readiness == "ready":
            operation_code = ("invalid_default_environment" if default_valid is False else
                              "approved_provider_operational" if local and approved else
                              "provider_operation_unsupported" if registration == "missing"
                              and sandbox_provider.REVIEWED_JOE_SUBMISSION is None else
                              "provider_operation_unavailable")
        readiness_info = {
            "enabled": state.enabled,
            "credential_configured": state.configured,
            "authentication_verified": verified,
            "environment_discovery_ready": freshness == "fresh" and verified and readiness in {"ready", "no_environments"},
            "default_environment_valid": default_valid,
            "local_requests_available": local,
            "provider_analysis_available": local and approved,
            "submission_provider_registered": registration != "missing",
            "submission_provider_approved": approved,
            "anonymous_requests_available": local and state.options.allow_anonymous_analysis,
            "last_verified_connection_at": last_verified_connection,
            "status_retrieval_available": reader is not None and readiness == "ready",
            "report_reference_retrieval_available": bool(reader and reader.report_references and readiness == "ready"),
            "code": operation_code,
        }
        if processor_diagnostics:
            readiness_info["reviewed_submission_present"] = sandbox_provider.REVIEWED_JOE_SUBMISSION is not None
            readiness_info["processor_registration"] = registration
            readiness_info["processor_context_available"] = context is not None
        providers.append({
            "id": provider.id, "name": provider.name, "configured": state.configured,
            "default_platform": state.options.default_platform or None,
            "default_environment": state.options.default_platform or None,
            "capabilities": capabilities,
            "platforms": platforms, "environments": list(environments), "catalog_state": freshness,
            "discovered_at": discovered_at, "readiness": readiness_info,
        })
    return providers


def analysis_query(*, file_id=None, provider="", platform="", status="", q=""):
    query = select(SandboxAnalysis, StoredFile.original_filename).outerjoin(
        StoredFile, SandboxAnalysis.file_id == StoredFile.id,
    ).options(selectinload(SandboxAnalysis.processing_job), selectinload(SandboxAnalysis.status_sync))
    if file_id is not None:
        query = query.where(SandboxAnalysis.file_id == file_id)
    if provider:
        query = query.where(SandboxAnalysis.provider == provider)
    if platform:
        query = query.where(SandboxAnalysis.platform == platform)
    if status:
        query = query.where(SandboxAnalysis.status == status)
    if q:
        query = query.where(or_(
            StoredFile.original_filename.contains(q, autoescape=True),
            SandboxAnalysis.id == q, SandboxAnalysis.file_id == q, SandboxAnalysis.external_case_id == q,
        ))
    return query


def analysis_dict(record: SandboxAnalysis, filename: str | None, *, reports: bool) -> dict:
    provider = PROVIDERS.get(record.provider)
    reference = provider.report_reference(record.report_reference) if provider and record.status == "completed" else None
    sync = record.status_sync
    if record.status not in TERMINAL:
        report_state = "pending"
    elif reference:
        report_state = "available" if reports else "restricted"
    elif record.status == "completed" and (not sync or sync.report_available is None):
        report_state = "unknown"
    else:
        report_state = "unavailable"
    job = record.processing_job
    reader = APPROVED_STATUS_READERS.get(record.provider)
    can_refresh = reader and (record.status not in TERMINAL or
                              (reports and record.status == "completed" and reader.report_references
                               and (not isinstance(reader, JoeStatusReader) or reference is None)))
    return {
        "request_id": record.id,
        "processing_state": job.state if job else ("linked" if record.provider_analysis_id else "local"),
        "processing_error": job.error_code if job else None,
        "last_synced_at": sync.synced_at if sync else None,
        "provider_status": sync.provider_status if sync else None,
        "sync_error": sync.error_code if sync else None,
        "id": record.id, "file_id": record.file_id, "filename": filename,
        "provider": record.provider, "provider_analysis_id": record.provider_analysis_id,
        "platform": record.platform, "environment_id": record.platform, "status": record.status, "requested_by": record.requested_by,
        "requester_type": record.requester_type, "created_at": record.created_at,
        "updated_at": record.updated_at, "completed_at": record.completed_at,
        "report_reference": reference if reports else None,
        "report_state": report_state,
        "refresh_available": bool(record.provider_analysis_id and can_refresh),
        "error_code": record.error_code, "error_message": record.error_message,
        "external_case_id": record.external_case_id,
    }


def paged_analyses(db, query, *, reports, limit=25, offset=0, oldest_first=False):
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    created_order = SandboxAnalysis.created_at.asc() if oldest_first else SandboxAnalysis.created_at.desc()
    rows = db.execute(query.order_by(created_order, SandboxAnalysis.id).offset(offset).limit(limit))
    return {"total": total, "limit": limit, "offset": offset,
            "items": [analysis_dict(record, filename, reports=reports) for record, filename in rows]}
