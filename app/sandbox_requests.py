"""Local sandbox request and discovery storage. This module has no transport for samples."""
import hashlib
import hmac
import json
import logging
from datetime import timedelta, timezone
import re

from fastapi import HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, inspect, select
from sqlalchemy.exc import IntegrityError

from .config import settings
from .features import feature_state
from .models import AuditEvent, SandboxAnalysis, SandboxDiscoveryDiagnostic, SandboxEnvironmentCatalog, SandboxProcessingJob, SandboxRequestReceipt, StoredFile, utcnow
from .sandbox_provider import Discovery, Environment, JOE, PROVIDERS, ProviderError, resolve_processor

MAX_CATALOG_AGE = timedelta(hours=24)
logger = logging.getLogger("uvicorn.error.dropzone.sandbox")


def migrate_sandbox_status(engine):
    """Expand the Phase 1 SQLite CHECK constraint without changing existing rows."""
    table = SandboxAnalysis.__table__
    if engine.dialect.name != "sqlite":
        return
    with engine.begin() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        schema = inspect(connection)
        if not schema.has_table(table.name):
            return
        constraint = next((item for item in schema.get_check_constraints(table.name)
                           if item["name"] == "sandbox_analysis_status"), None)
        if not constraint or "'requested'" in constraint["sqltext"]:
            return
        indexes = schema.get_indexes(table.name)
        connection.exec_driver_sql("ALTER TABLE sandbox_analyses RENAME TO sandbox_analyses_phase1")
        for index in indexes:
            name = connection.dialect.identifier_preparer.quote(index["name"])
            connection.exec_driver_sql(f"DROP INDEX {name}")
        table.create(connection)
        columns = ", ".join(connection.dialect.identifier_preparer.quote(column.name) for column in table.columns)
        connection.exec_driver_sql(
            f"INSERT INTO sandbox_analyses ({columns}) SELECT {columns} FROM sandbox_analyses_phase1"
        )
        connection.exec_driver_sql("DROP TABLE sandbox_analyses_phase1")


def catalog_context(provider, endpoint, credential):
    value = json.dumps([provider, endpoint, credential.get_secret_value()], separators=(",", ":")).encode()
    return hmac.new(settings.session_secret.encode(), b"sandbox-catalog:" + value, hashlib.sha256).hexdigest()


def store_catalog(db, context, provider, discovery: Discovery | None, code: str = "ok"):
    db.merge(SandboxDiscoveryDiagnostic(context=context, code=code))
    current = db.get(SandboxEnvironmentCatalog, context)
    if current and (
        (discovery is None and current.authenticated)
        or ((discovery is None or discovery.environments is None) and current.environments is not None)
    ):
        return
    db.merge(SandboxEnvironmentCatalog(
        context=context, provider=provider, authenticated=bool(discovery and discovery.authenticated),
        environments=json.dumps([item.model_dump() for item in discovery.environments])
        if discovery and discovery.environments is not None else None,
        discovered_at=utcnow(),
    ))
    expired = select(SandboxEnvironmentCatalog.context).where(
        SandboxEnvironmentCatalog.discovered_at < utcnow() - timedelta(days=7),
        SandboxEnvironmentCatalog.context != context,
    )
    db.execute(delete(SandboxDiscoveryDiagnostic).where(SandboxDiscoveryDiagnostic.context.in_(expired)))
    db.execute(delete(SandboxEnvironmentCatalog).where(SandboxEnvironmentCatalog.context.in_(expired)))


def get_catalog(db, provider, options, credential):
    snapshot = db.get(SandboxEnvironmentCatalog, catalog_context(provider, options.endpoint, credential))
    if snapshot is None:
        return "invalidated", (), None, False
    if snapshot.environments is None:
        return "unavailable", (), snapshot.discovered_at, snapshot.authenticated
    entries = tuple(Environment.model_validate(item) for item in json.loads(snapshot.environments))
    fresh = utcnow() - snapshot.discovered_at.replace(tzinfo=timezone.utc) <= MAX_CATALOG_AGE
    return "fresh" if fresh else "stale", entries, snapshot.discovered_at, snapshot.authenticated


class AnalysisRequest(BaseModel):
    file_id: str = Field(max_length=36)
    provider: str = Field(max_length=64)
    environment_id: str = Field(max_length=128)
    external_case_id: str = Field(default="", max_length=128)
    authorized: bool


READINESS_ERRORS = {
    "disabled": "JoeSandbox is disabled.",
    "not_configured": "JoeSandbox has no usable API credential.",
    "provider_unavailable": "JoeSandbox is unavailable or its endpoint is no longer approved.",
    "catalog_unavailable": "Test the JoeSandbox connection to refresh its environment catalog.",
    "invalid_credentials": "JoeSandbox rejected the configured API key.",
    "connectivity_failure": "DropZone could not reach JoeSandbox securely.",
    "temporarily_degraded": "JoeSandbox is temporarily unavailable. Retest its connection.",
    "discovery_failed": "JoeSandbox environment discovery failed. Retest its connection.",
    "no_environments": "The JoeSandbox catalog contains no available environments.",
}


def provider_readiness(db, provider_id, state=None):
    provider = PROVIDERS[provider_id]
    state = state or feature_state(db, provider_id)
    if not state.enabled:
        return "disabled", ()
    if state.credential_unavailable:
        return "provider_unavailable", ()
    if not state.configured:
        return "not_configured", ()
    if not state.operational:
        return "provider_unavailable", ()
    try:
        provider.validate_configuration(state.options)
    except ProviderError:
        return "provider_unavailable", ()
    diagnostic = db.get(SandboxDiscoveryDiagnostic, catalog_context(provider_id, state.options.endpoint, state.credential))
    if diagnostic and diagnostic.code != "ok":
        code = diagnostic.code
        if code == "invalid_credentials":
            return "invalid_credentials", ()
        if code in {"connectivity", "tls_validation"}:
            return "connectivity_failure", ()
        if code in {"timeout", "rate_limited", "unavailable"}:
            return "temporarily_degraded", ()
        return "discovery_failed", ()
    freshness, environments, _, _ = get_catalog(db, provider_id, state.options, state.credential)
    if freshness != "fresh":
        return "catalog_unavailable", ()
    available = tuple(item for item in environments if item.available is not False)
    return ("ready", available) if available else ("no_environments", ())


class SandboxDuplicateError(HTTPException):
    def __init__(self, detail: str):
        super().__init__(409, detail=detail)


def create_request(db, data: AnalysisRequest, principal: str, name: str, source: str, key: str,
                   *, source_ip: str | None = None):
    if not data.authorized:
        raise HTTPException(403, detail="Explicit analysis authorization is required.")
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", key):
        raise HTTPException(422, detail="A valid idempotency key is required.")
    receipt_id = hashlib.sha256(f"{principal}:{key}".encode()).hexdigest()
    payload_digest = hashlib.sha256(data.model_dump_json().encode()).hexdigest()

    def existing(receipt):
        if receipt.payload_digest != payload_digest:
            raise SandboxDuplicateError("That idempotency key was used for a different analysis request.")
        record = db.get(SandboxAnalysis, receipt.analysis_id)
        if record:
            db.add(AuditEvent(event_type="SANDBOX_REQUEST_REPLAY", username=name, file_id=record.file_id,
                              detail=f"analysis={record.id} origin={source}"))
            db.commit()
            logger.info("sandbox request replayed analysis=%s origin=%s", record.id, source)
        return record

    receipt = db.get(SandboxRequestReceipt, receipt_id)
    if receipt:
        return existing(receipt)
    if not settings.sandbox_requests_allowed:
        raise HTTPException(403, detail="Deployment policy does not permit new sandbox analysis requests.")
    if source == "anonymous":
        state = feature_state(db, JOE)
        if data.provider != JOE or not state.enabled or not state.options.allow_anonymous_analysis:
            raise HTTPException(403, detail="Anonymous sandbox requests are disabled.")
    if db.get(StoredFile, data.file_id) is None:
        raise HTTPException(404, detail="File not found.")
    provider = PROVIDERS.get(data.provider)
    if provider is None:
        raise HTTPException(422, detail="Unknown sandbox provider.")
    readiness, environments = provider_readiness(db, data.provider)
    if readiness != "ready":
        detail = "JoeSandbox analysis is currently unavailable." if source == "anonymous" else READINESS_ERRORS[readiness]
        raise HTTPException(409, detail=detail)
    if not any(item.id == data.environment_id for item in environments):
        raise HTTPException(422, detail="The provider did not list that environment as available.")
    if source == "anonymous":
        if not source_ip:
            raise HTTPException(403, detail="The client address could not be verified.")
        recent = select(func.count()).select_from(AuditEvent).where(
            AuditEvent.event_type == "SANDBOX_ANONYMOUS_REQUESTED",
            AuditEvent.created_at >= utcnow() - timedelta(hours=1),
        )
        if db.scalar(recent) >= 20 or db.scalar(recent.where(AuditEvent.source_ip == source_ip)) >= 3:
            raise HTTPException(429, detail="Anonymous analysis request limit reached. Try again later.")
        if db.scalar(select(SandboxAnalysis.id).where(
            SandboxAnalysis.file_id == data.file_id, SandboxAnalysis.requester_type == "anonymous",
            SandboxAnalysis.status.in_(("requested", "queued", "running", "unknown")),
        ).limit(1)):
            raise SandboxDuplicateError("This file already has an active anonymous analysis request.")
    record = SandboxAnalysis(
        file_id=data.file_id, provider=data.provider, platform=data.environment_id, status="requested",
        requested_by=name, requester_type=source, external_case_id=data.external_case_id.strip() or None,
    )
    try:
        db.add(record)
        db.flush()
        if db.get_bind().dialect.name == "sqlite":
            state = feature_state(db, data.provider)
            context = catalog_context(data.provider, state.options.endpoint, state.credential)
            processor, _ = resolve_processor(data.provider, context)
            if processor is not None:
                db.add(SandboxProcessingJob(analysis_id=record.id, context=context, principal=principal))
                db.add(AuditEvent(event_type="SANDBOX_PROCESSING", file_id=record.file_id,
                                  detail=f"analysis={record.id} state=queued"))
        db.add(SandboxRequestReceipt(id=receipt_id, analysis_id=record.id, payload_digest=payload_digest))
        db.add(AuditEvent(event_type="SANDBOX_ANONYMOUS_REQUESTED" if source == "anonymous" else "SANDBOX_ANALYSIS_REQUESTED",
                          username=name, source_ip=source_ip, file_id=data.file_id,
                          detail=f"analysis={record.id} provider={data.provider} origin={source}"))
        db.commit()
    except IntegrityError:
        db.rollback()
        receipt = db.get(SandboxRequestReceipt, receipt_id)
        if receipt:
            return existing(receipt)
        raise
    logger.info("sandbox request accepted analysis=%s provider=%s origin=%s", record.id, record.provider, source)
    return record
