"""Read-only sandbox provider contract."""
import asyncio
import json
import logging
import ssl
from collections import Counter
from hmac import compare_digest
from time import monotonic
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from inspect import iscoroutinefunction
from math import ceil
from typing import Protocol
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, Field, SecretStr, field_validator

from .config import settings

JOE = "joesandbox"
JOE_CLOUD = "https://jbxcloud.joesecurity.org/api"
logger = logging.getLogger("uvicorn.error.dropzone.joesandbox")
MEDIA_TYPES = {"application/json", "application/vnd.api+json", "text/html", "text/plain"}
ENVELOPE_FIELDS = {"data", "errors", "pagination"}
PLATFORM = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


class JoeOptions(BaseModel):
    endpoint: str = JOE_CLOUD
    default_platform: str = ""
    allow_anonymous_analysis: bool = False

    @field_validator("endpoint")
    @classmethod
    def check_endpoint(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        url = urlsplit(value)
        if (
            url.scheme != "https" or not url.hostname
            or url.username is not None or url.password is not None or url.query or url.fragment
            or (url.port is not None and url.port == 0)
            or not url.path.endswith("/api") or not re.fullmatch(r"https://[A-Za-z0-9.:[\]-]+/[A-Za-z0-9._/-]+", value)
        ):
            raise ValueError("Enter an approved HTTPS Joe Sandbox API base URL.")
        return value

    @field_validator("default_platform")
    @classmethod
    def check_platform(cls, value: str) -> str:
        value = value.strip()
        if value and not PLATFORM.fullmatch(value):
            raise ValueError("Enter a provider system identifier.")
        return value


class ProviderError(Exception):
    def __init__(self, code: str, message: str, *, retry_after: int | None = None):
        super().__init__(message)
        self.code = code
        self.retry_after = retry_after


class Environment(BaseModel):
    id: str
    name: str
    os: str | None = None
    platform: str | None = None
    architecture: str | None = None
    available: bool | None = None
    capabilities: dict[str, bool] = Field(default_factory=dict)


@dataclass(frozen=True)
class Discovery:
    authenticated: bool
    environments: tuple[Environment, ...] | None

    @property
    def platforms(self) -> tuple[str, ...] | None:
        if self.environments is None:
            return None
        return tuple(environment.id for environment in self.environments)

    def capabilities(self) -> dict:
        return {
            "authentication_verified": self.authenticated,
            "platform_discovery_verified": self.platforms is not None,
            "submission_entitlement": "unverified",
            "sample_submission": False,
            "cancellation": False,
        }


class SandboxProvider(Protocol):
    id: str
    name: str

    def validate_configuration(self, options: BaseModel) -> None: ...
    async def discover(self, options: BaseModel, credential: SecretStr) -> Discovery: ...
    def normalize_status(self, value: str) -> str: ...
    def report_reference(self, value: str | None) -> str | None: ...


class JoeSandbox:
    id = JOE
    name = "JoeSandbox"

    async def _read(self, client, endpoint, operation, key, *, resource="server", **fields_to_send):
        start = monotonic()
        status = None
        media_type = structure = outcome = "-"
        fields = []
        unknown_fields = 0
        provider_code = None
        try:
            async with client.stream("POST", f"{endpoint}/v2/{resource}/{operation}",
                                     data={"apikey": key, **fields_to_send}) as response:
                status = response.status_code
                media = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                media_type = media if media in MEDIA_TYPES else ("other" if media else "missing")
                data = bytearray()
                async for chunk in response.aiter_bytes(chunk_size=65536):
                    data.extend(chunk)
                    if len(data) > 1024**2:
                        raise ProviderError("provider_response", "JoeSandbox returned an oversized response.")
                try:
                    body = json.loads(data)
                except (ValueError, RecursionError):
                    body = None
                    structure = "invalid_json"
                else:
                    structure = type(body).__name__
                if isinstance(body, dict):
                    fields = sorted(ENVELOPE_FIELDS.intersection(body))
                    unknown_fields = len(body) - len(fields)
                    errors = body.get("errors")
                    first = errors[0] if isinstance(errors, list) and errors else None
                    code = first.get("code") if isinstance(first, dict) else None
                    # log only documented numeric error codes, never messages
                    provider_code = code if type(code) is int and 2 <= code <= 8 else None
                    if response.is_success and not errors and "data" in body:
                        return body["data"]
                if response.status_code == 429:
                    raise ProviderError("rate_limited", "JoeSandbox rate limited the request.",
                                        retry_after=_retry_after(response.headers.get("retry-after")))
                if provider_code == 4 or response.status_code == 401:
                    raise ProviderError("invalid_credentials", "JoeSandbox rejected the API key.")
                if provider_code == 7 or response.status_code == 403:
                    raise ProviderError("permission_denied", "JoeSandbox denied access to this operation.")
                if provider_code == 8 or response.status_code == 404:
                    raise ProviderError("unsupported_endpoint", "This JoeSandbox operation is unavailable.")
                if provider_code in {5, 6}:
                    raise ProviderError("unavailable", "JoeSandbox reported a server error.")
                if provider_code is not None or (isinstance(body, dict) and body.get("errors")):
                    raise ProviderError("provider_api_error", "JoeSandbox reported an API error.")
                if not response.is_success:
                    raise ProviderError("unexpected_http", f"JoeSandbox returned HTTP {status}.")
                if structure == "invalid_json":
                    raise ProviderError("invalid_json", "JoeSandbox returned invalid JSON.")
                raise ProviderError("invalid_envelope", "JoeSandbox returned JSON without the expected data envelope.")
        except (httpx.HTTPError, httpx.InvalidURL) as error:
            failure = _transport_error(error)
            outcome = failure.code
            raise failure from None
        except ProviderError as error:
            outcome = error.code
            raise
        finally:
            logger.log(
                logging.INFO if outcome == "-" else logging.WARNING,
                "joesandbox operation=%s http_status=%s content_type=%s structure=%s fields=%s "
                "unknown_fields=%d provider_code=%s error=%s duration_ms=%d",
                operation, status, media_type, structure, fields, unknown_fields, provider_code,
                outcome, int((monotonic() - start) * 1000),
            )

    def validate_configuration(self, options: JoeOptions) -> None:
        allowed = {JOE_CLOUD, *(item.strip().rstrip("/") for item in settings.joesandbox_endpoints.split(","))}
        if options.endpoint not in allowed:
            raise ProviderError("endpoint_not_approved", "Approve this JoeSandbox endpoint in the service environment.")

    async def discover(self, options: JoeOptions, credential: SecretStr) -> Discovery:
        key = credential.get_secret_value()
        if not key:
            raise ProviderError("missing_credentials", "Enter or save a JoeSandbox API key.")
        # Revalidate saved endpoints against current service policy before sending credentials.
        self.validate_configuration(options)
        try:
            async with asyncio.timeout(15), httpx.AsyncClient(
                timeout=10, follow_redirects=False, headers={"User-Agent": "MARE DropZone"},
            ) as client:
                info = await self._read(client, options.endpoint, "info", key)
                if not isinstance(info, dict):
                    raise ProviderError("provider_response", "JoeSandbox returned invalid server information.")
                try:
                    systems = await self._read(client, options.endpoint, "systems", key)
                except ProviderError as error:
                    if error.code in {"permission_denied", "unsupported_endpoint"}:
                        return Discovery(True, None)
                    raise
        except TimeoutError:
            logger.warning("joesandbox operation=discovery error=timeout")
            raise ProviderError("timeout", "JoeSandbox discovery timed out.") from None
        except (httpx.HTTPError, httpx.InvalidURL, OSError) as error:
            failure = _transport_error(error)
            logger.warning("joesandbox operation=discovery error=%s", failure.code)
            raise failure from None
        return Discovery(True, _normalize_systems(systems, key))

    def normalize_status(self, value: str) -> str:
        return {
            "requested": "requested", "queued": "queued", "pending": "queued", "running": "running",
            "finished": "completed", "completed": "completed",
            "failed": "failed", "error": "failed", "cancelled": "cancelled", "canceled": "cancelled",
        }.get(value.strip().lower(), "unknown")

    def report_reference(self, value: str | None) -> str | None:
        # Joe's analysis lookup uses the numeric web ID. Display it as text.
        return value if value and re.fullmatch(r"[0-9]{1,32}", value) else None


def _retry_after(header: str | None) -> int | None:
    if not header or len(header) > 80:
        return None
    if re.fullmatch(r"[0-9]{1,9}", header):
        return int(header)
    try:
        date = parsedate_to_datetime(header)
        return max(0, ceil((date - datetime.now(timezone.utc)).total_seconds()))
    except (ValueError, TypeError, OverflowError):
        return None


def _transport_error(error: Exception) -> ProviderError:
    if isinstance(error, httpx.TimeoutException):
        return ProviderError("timeout", "JoeSandbox discovery timed out.")
    cause = error
    seen = set()
    while cause is not None and cause not in seen:
        if isinstance(cause, ssl.SSLCertVerificationError):
            return ProviderError("tls_validation", "JoeSandbox TLS certificate validation failed.")
        seen.add(cause)
        cause = cause.__cause__ or cause.__context__
    return ProviderError("connectivity", "Could not reach JoeSandbox securely.")


def _normalize_systems(systems, key: str) -> tuple[Environment, ...]:
    start = monotonic()
    shape = type(systems).__name__
    if isinstance(systems, dict) and "systems" in systems:
        systems = systems["systems"]
        shape += f"/systems:{type(systems).__name__}"
    if (
        isinstance(systems, dict)
        and not ENVELOPE_FIELDS.union({"status", "message"}).intersection(systems)
        and all(isinstance(item, (dict, str)) for item in systems.values())
    ):
        systems = [
            {**(data if isinstance(data, dict) else {"display_name": data}), "id": identifier}
            for identifier, data in systems.items()
        ]
    if not isinstance(systems, list):
        logger.warning("joesandbox operation=normalize_systems structure=%s error=unsupported_structure duration_ms=%d",
                       shape, int((monotonic() - start) * 1000))
        raise ProviderError("unsupported_structure", "JoeSandbox returned an unsupported system catalog structure.")

    environments: dict[str, Environment] = {}
    rejected: Counter[str] = Counter()
    for system in systems:
        if not isinstance(system, (dict, str)):
            rejected["invalid_entry_type"] += 1
            continue
        item = system if isinstance(system, dict) else {"id": system}
        # In name-keyed Joe system records, the symbolic name is supplied
        # verbatim by the provider. A description or display label is never an ID.
        identifier = item.get("id", item.get("name"))
        if not isinstance(identifier, str) or not PLATFORM.fullmatch(identifier):
            rejected["missing_or_invalid_identifier"] += 1
            continue
        if key in identifier:
            rejected["credential_echo"] += 1
            continue
        if identifier in environments:
            rejected["duplicate_identifier"] += 1
            continue

        def label(field):
            value = item.get(field)
            return value if isinstance(value, str) and value.isprintable() and len(value) <= 128 and key not in value else None

        raw_capabilities = item.get("capabilities")
        capabilities = {
            name: enabled for name, enabled in raw_capabilities.items()
            if key not in name and PLATFORM.fullmatch(name) and isinstance(enabled, bool)
        } if isinstance(raw_capabilities, dict) else {}
        environments[identifier] = Environment(
            id=identifier, name=label("display_name") or label("description") or label("name") or identifier,
            os=label("os"), platform=label("platform"), architecture=label("architecture"),
            available=item.get("available") if isinstance(item.get("available"), bool) else None,
            capabilities=capabilities,
        )
    failed = bool(systems and not environments)
    logger.log(
        logging.WARNING if failed else logging.INFO,
        "joesandbox operation=normalize_systems structure=%s returned=%d normalized=%d rejected=%d reasons=%s error=%s duration_ms=%d",
        shape, len(systems), len(environments), sum(rejected.values()), dict(rejected),
        "normalization_failed" if failed else "-", int((monotonic() - start) * 1000),
    )
    if failed:
        raise ProviderError("normalization_failed", "JoeSandbox returned systems, but none had a usable provider identifier. Check the discovery logs.")
    return tuple(environments[key] for key in sorted(environments))


PROVIDERS: dict[str, SandboxProvider] = {JOE: JoeSandbox()}


@dataclass(frozen=True)
class AnalysisObservation:
    status: str
    report_reference: str | None = None
    report_available: bool | None = None


class SandboxStatusReader(Protocol):
    report_references: bool

    async def read_status(self, options: BaseModel, credential: SecretStr,
                          provider_analysis_id: str) -> AnalysisObservation: ...



class JoeStatusReader:
    """Read a tenant-bound web ID and check report response headers."""
    def __init__(self, *, report_references: bool = False):
        self.report_references = report_references

    async def read_status(self, options: JoeOptions, credential: SecretStr,
                          provider_analysis_id: str) -> AnalysisObservation:
        provider = PROVIDERS[JOE]
        provider.validate_configuration(options)
        if not provider.report_reference(provider_analysis_id):
            raise ProviderError("invalid_analysis_id", "JoeSandbox requires a numeric analysis web ID.")
        key = credential.get_secret_value()
        async with httpx.AsyncClient(timeout=8, follow_redirects=False,
                                     headers={"User-Agent": "MARE DropZone"}) as client:
            result = await provider._read(client, options.endpoint, "info", key, resource="analysis",
                                          webid=provider_analysis_id)
        status = result.get("status") if isinstance(result, dict) else None
        if not isinstance(status, str) or not status.strip() or key in status:
            raise ProviderError("invalid_provider_status", "JoeSandbox returned an unusable analysis status.")
        return AnalysisObservation(status)

    async def read_report(self, options: JoeOptions, credential: SecretStr,
                          provider_analysis_id: str) -> AnalysisObservation:
        if not self.report_references:
            raise ProviderError("report_check_disabled", "JoeSandbox report checks are disabled.")
        provider = PROVIDERS[JOE]
        provider.validate_configuration(options)
        if not provider.report_reference(provider_analysis_id):
            raise ProviderError("invalid_analysis_id", "JoeSandbox requires a numeric analysis web ID.")
        try:
            async with httpx.AsyncClient(timeout=8, follow_redirects=False,
                                         headers={"User-Agent": "MARE DropZone"}) as client:
                async with client.stream(
                    "POST", f"{options.endpoint}/v2/analysis/download",
                    data={"apikey": credential.get_secret_value(), "webid": provider_analysis_id, "type": "html"},
                ) as response:
                    if response.status_code == 429:
                        raise ProviderError("rate_limited", "JoeSandbox rate limited the report check.",
                                            retry_after=_retry_after(response.headers.get("retry-after")))
                    disposition = response.headers.get("content-disposition", "").split(";", 1)[0].strip().lower()
                    if response.status_code == 200 and disposition == "attachment":
                        return AnalysisObservation("completed", provider_analysis_id, True)
        except (httpx.HTTPError, httpx.InvalidURL) as error:
            raise _transport_error(error) from None
        raise ProviderError("report_unverified", "JoeSandbox did not confirm report availability.")


# An operator must approve read-only lookup for the configured tenant.
APPROVED_STATUS_READERS: dict[str, SandboxStatusReader] = (
    {JOE: JoeStatusReader(report_references=settings.joesandbox_report_check_allowed)}
    if settings.joesandbox_status_lookup_allowed else {}
)


@dataclass(frozen=True)
class ProcessingRequest:
    request_id: str
    file_id: str
    environment_id: str


@dataclass(frozen=True)
class ProcessingResult:
    provider_analysis_id: str
    status: str


class NotDispatched(Exception):
    """An adapter can prove that it did not create any external analysis."""
    def __init__(self, *, retry_after: int | None = None):
        self.retry_after = retry_after


class SandboxProcessor(Protocol):
    def approved_for(self, configuration_context: str) -> bool: ...
    async def process(self, request: ProcessingRequest) -> ProcessingResult: ...


class JoeSubmissionOperation(Protocol):
    """Reviewed, tenant-specific operation behind the JoeSandbox processor."""
    provider_id: str

    def approved_for(self, configuration_context: str) -> bool: ...
    async def submit(self, options: JoeOptions, credential: SecretStr,
                     request: ProcessingRequest) -> ProcessingResult: ...


@dataclass(frozen=True)
class JoeSandboxProcessor:
    operation: JoeSubmissionOperation
    options: JoeOptions
    credential: SecretStr
    context: str

    def approved_for(self, configuration_context: str) -> bool:
        return (
            self.operation.provider_id == JOE
            and compare_digest(self.context, configuration_context)
            and self.operation.approved_for(configuration_context) is True
        )

    async def process(self, request: ProcessingRequest) -> ProcessingResult:
        if not self.approved_for(self.context):
            raise NotDispatched()
        result = await self.operation.submit(self.options, self.credential, request)
        # The worker validates the authoritative web ID and applies the
        # adapter's status normalization before persisting any linkage.
        return result


# A reviewed, code-supplied operation is required to activate the processor.
# This release ships without a file submission operation.
REVIEWED_JOE_SUBMISSION: JoeSubmissionOperation | None = None
APPROVED_PROCESSORS: dict[str, SandboxProcessor] = {}


def resolve_processor(provider_id: str, context: str | None) -> tuple[SandboxProcessor | None, str]:
    """Check the code registration and approval for the supplied configuration."""
    if provider_id not in APPROVED_PROCESSORS:
        return None, "missing"
    processor = APPROVED_PROCESSORS[provider_id]
    if settings.is_production and (
        provider_id != JOE or type(processor) is not JoeSandboxProcessor
        or processor.operation is not REVIEWED_JOE_SUBMISSION
    ):
        return None, "invalid"
    approval = getattr(processor, "approved_for", None)
    if not callable(approval) or iscoroutinefunction(approval) or not iscoroutinefunction(
        getattr(processor, "process", None)
    ):
        return None, "invalid"
    if context is None:
        return None, "context_unavailable"
    try:
        if approval(context) is True:
            return processor, "approved"
    except Exception:
        logger.warning("sandbox processor approval check failed provider=%s", provider_id)
        return None, "approval_error"
    return None, "unapproved"
