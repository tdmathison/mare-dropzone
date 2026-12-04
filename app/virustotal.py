import asyncio
import json
import logging
import re
import ssl
from time import monotonic
from contextlib import asynccontextmanager
from shutil import disk_usage
from tempfile import TemporaryFile

import httpx
from fastapi import UploadFile

from .config import settings
from .features import CREDENTIAL_ERRORS, FeatureState


API_ROOT = "https://www.virustotal.com/api/v3/files"
logger = logging.getLogger("uvicorn.error.dropzone.virustotal")
# VirusTotal documents this host for its signed sample URLs.
DOCUMENTED_DOWNLOAD_HOST = "vtsamples.commondatastorage.googleapis.com"
REPORT_TYPES = {"application/json", "application/vnd.api+json"}
REDIRECTS = {301, 302, 303, 307, 308}
PROVIDER_ERROR_CODES = {
    "NotAvailableYet", "BadRequestError", "InvalidArgumentError", "AuthenticationRequiredError",
    "WrongCredentialsError", "UserNotActiveError", "ForbiddenError", "NotFoundError",
    "QuotaExceededError", "TooManyRequestsError", "TransientError", "DeadlineExceededError",
}
HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
ERRORS = {
    **{code: (503, message) for code, message in CREDENTIAL_ERRORS.items()},
    "invalid_hash": (422, "Enter an MD5, SHA-1, or SHA-256 hexadecimal hash."),
    "unsupported_provider": (422, "Choose VirusTotal as the acquisition provider."),
    "anonymous_rate_limited": (429, "Anonymous acquisition limit reached. Try again later."),
    "unavailable": (503, "VirusTotal acquisition is temporarily unavailable."),
    "disabled": (503, "VirusTotal acquisition is disabled."),
    "missing_credentials": (503, "The VirusTotal credential is not configured."),
    "credential_unavailable": (503, "DropZone could not read the stored VirusTotal API key. Contact an administrator."),
    "invalid_credentials": (502, "VirusTotal rejected the API credential."),
    "provider_permissions": (502, "The VirusTotal credential lacks the required permission."),
    "not_found": (404, "VirusTotal has no report for this hash."),
    "content_unavailable": (404, "A report is available, but VirusTotal could not serve the file."),
    "report_unavailable": (404, "VirusTotal has not made the file report available yet."),
    "rate_limited": (429, "VirusTotal rate limit reached. Try again later."),
    "quota_exhausted": (429, "VirusTotal reported that the account quota is exhausted."),
    "proxy_authentication": (502, "The outbound proxy requires authentication. Check the DropZone service proxy settings."),
    "proxy_failure": (502, "DropZone could not reach VirusTotal through the configured proxy."),
    "tls_verification": (502, "DropZone could not verify the TLS certificate. Check the service trust configuration."),
    "tls_failure": (502, "DropZone could not establish a TLS connection to VirusTotal."),
    "provider_unreachable": (502, "DropZone could not connect to VirusTotal."),
    "provider_response": (502, "DropZone could not validate the VirusTotal response. Check the job diagnostics for the failed operation."),
    "timeout": (504, "VirusTotal acquisition timed out."),
    "too_large": (413, "The file exceeds the configured acquisition size limit."),
    "insufficient_storage": (507, "DropZone has insufficient free space to acquire this file."),
    "hash_mismatch": (422, "The downloaded file does not match the expected hashes."),
    "queue_full": (429, "The acquisition queue is full. Try again later."),
    "user_busy": (429, "You already have an acquisition pending or in progress."),
    "authentication_required": (401, "Authentication is required to acquire files."),
    "permission_denied": (403, "You do not have permission to acquire files."),
    "interrupted": (503, "The acquisition was interrupted. Submit a new request to retry."),
    "ingestion_failed": (500, "DropZone could not store the acquired file."),
}


class AcquisitionError(Exception):
    def __init__(self, code: str, *, reason: str = "-", provider_code: str = "-"):
        self.code = code
        self.reason = reason
        self.provider_code = provider_code
        self.status_code, self.message = ERRORS[code]
        super().__init__(self.message)


def normalize_hash(value: str) -> tuple[str, str]:
    value = value.strip().lower()
    if len(value) not in HASH_TYPES or not re.fullmatch(r"[0-9a-f]+", value):
        raise AcquisitionError("invalid_hash")
    return HASH_TYPES[len(value)], value


def check_available(state: FeatureState) -> None:
    if not state.enabled:
        raise AcquisitionError("disabled")
    if state.credential_unavailable:
        raise AcquisitionError(state.credential_error or "credential_unavailable")
    if state.availability == "unconfigured":
        raise AcquisitionError(state.connection_result if state.configured else "missing_credentials")
    if not state.operational:
        raise AcquisitionError("unavailable")


def _media_type(response: httpx.Response) -> str:
    return response.headers.get("content-type", "").split(";", 1)[0].strip().lower()


def _log_media_type(response: httpx.Response | None) -> str:
    if response is None:
        return "-"
    media = _media_type(response)
    safe_types = REPORT_TYPES | {"text/html", "text/plain", "application/octet-stream", "application/xml"}
    return media if media in safe_types else ("other" if media else "missing")


def _network_code(error: httpx.RequestError) -> str:
    # HTTPX represents a CONNECT 407 as ProxyError, not an HTTP response.
    if isinstance(error, httpx.ProxyError) and str(error).startswith("407 "):
        return "proxy_authentication"
    if isinstance(error, httpx.TimeoutException):
        return "timeout"
    current = error
    seen = set()
    while current is not None and current not in seen:
        seen.add(current)
        if isinstance(current, ssl.SSLCertVerificationError):
            return "tls_verification"
        if isinstance(current, ssl.SSLError):
            return "tls_failure"
        current = current.__cause__ or current.__context__
    return "proxy_failure" if isinstance(error, httpx.ProxyError) else "provider_unreachable"


@asynccontextmanager
async def _exchange(client, url, headers, *, job_id: str, digest: str, operation: str):
    start = monotonic()
    response = None
    error_code = reason = provider_code = exception = "-"
    try:
        async with client.stream("GET", url, headers=headers) as response:
            yield response
    except AcquisitionError as error:
        error_code, reason, provider_code = error.code, error.reason, error.provider_code
        exception = type(error).__name__
        raise
    except (httpx.RequestError, httpx.InvalidURL) as error:
        error_code = _network_code(error) if isinstance(error, httpx.RequestError) else "provider_response"
        exception = type(error).__name__
        raise AcquisitionError(error_code) from None
    except BaseException as error:
        exception = type(error).__name__
        raise
    finally:
        status = response.status_code if response is not None else None
        logger.log(
            logging.WARNING if exception != "-" else logging.INFO,
            "virustotal job=%s hash=%s operation=%s http_status=%s content_type=%s duration_ms=%d "
            "redirect=%s provider_code=%s error=%s reason=%s exception=%s",
            job_id, digest, operation, status or "-", _log_media_type(response),
            int((monotonic() - start) * 1000), status in REDIRECTS, provider_code, error_code, reason, exception,
        )


async def _read_json(response: httpx.Response, limit: int):
    if _media_type(response) not in REPORT_TYPES:
        raise AcquisitionError("provider_response", reason="unexpected_json_content_type")
    if response.headers.get("content-encoding", "identity").lower() != "identity":
        raise AcquisitionError("provider_response", reason="unexpected_json_content_encoding")
    data = bytearray()
    async for chunk in response.aiter_bytes(chunk_size=64 * 1024):
        data.extend(chunk)
        if len(data) > limit:
            raise AcquisitionError("provider_response", reason="json_limit_exceeded")
    try:
        return json.loads(data)
    except (ValueError, RecursionError):
        raise AcquisitionError("provider_response", reason="invalid_json") from None


async def _check_response(response: httpx.Response, *, report: bool, api_request: bool) -> None:
    status = response.status_code
    if status == 200:
        return
    if status == 407:
        raise AcquisitionError("proxy_authentication")
    if _media_type(response) == "text/html" and api_request:
        raise AcquisitionError("provider_response", reason="html_from_api")
    provider_code = "-"
    if api_request and _media_type(response) in REPORT_TYPES:
        try:
            raw = (await _read_json(response, 64 * 1024))["error"]["code"]
            if isinstance(raw, str) and raw in PROVIDER_ERROR_CODES:
                provider_code = raw
        except (AcquisitionError, KeyError, TypeError):
            pass
    if status == 400 and provider_code == "NotAvailableYet":
        code = "report_unavailable" if report else "content_unavailable"
    elif status == 429 and provider_code == "QuotaExceededError":
        code = "quota_exhausted"
    else:
        code = {
            401: "invalid_credentials" if api_request else "content_unavailable",
            403: "provider_permissions" if api_request else "content_unavailable",
            404: "not_found" if report else "content_unavailable",
            410: "content_unavailable",
            429: "rate_limited",
            503: "provider_unreachable",
            504: "timeout",
        }.get(status, "provider_response")
    raise AcquisitionError(code, provider_code=provider_code)


def _download_redirect(response: httpx.Response) -> httpx.URL:
    location = response.headers.get("location", "")
    try:
        url = response.request.url.join(location)
    except (ValueError, httpx.InvalidURL):
        raise AcquisitionError("provider_response", reason="invalid_redirect") from None
    if (
        not location
        or url.scheme != "https"
        or url.userinfo
        or url.port not in (None, 443)
        or not (
            url.host in {"virustotal.com", "storage.googleapis.com", DOCUMENTED_DOWNLOAD_HOST}
            or url.host.endswith((".virustotal.com", ".storage.googleapis.com"))
        )
    ):
        raise AcquisitionError("provider_response", reason="untrusted_or_missing_redirect")
    return url


async def _report(
    client: httpx.AsyncClient, headers: dict, kind: str, digest: str, job_id: str,
    *, probe: bool = False,
) -> tuple[str, int]:
    operation = "connection_test" if probe else "metadata"
    async with _exchange(client, f"{API_ROOT}/{digest}", headers, job_id=job_id, digest=digest, operation=operation) as response:
        await _check_response(response, report=True, api_request=True)
        data = await _read_json(response, 4 * 1024 * 1024)
        try:
            item = data["data"]
            attributes = item["attributes"]
            sha256 = item["id"]
            size = attributes["size"]
            if (
                item["type"] != "file"
                or not re.fullmatch(r"[0-9a-f]{64}", sha256)
                or attributes["sha256"] != sha256
                or attributes[kind] != digest
                or type(size) is not int
                or size < 0
            ):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise AcquisitionError("provider_response", reason="invalid_file_metadata") from None
        if not probe and attributes.get("downloadable") is False:
            raise AcquisitionError("content_unavailable", reason="report_marks_file_unavailable")
    return sha256, size


async def _download(
    client: httpx.AsyncClient, sha256: str, headers: dict, target, size: int, limit: int,
    *, job_id: str, digest: str,
) -> None:
    url = f"{API_ROOT}/{sha256}/download"
    for hop in range(4):
        operation = "authorize_download" if hop == 0 else "signed_download"
        async with _exchange(client, url, headers, job_id=job_id, digest=digest, operation=operation) as response:
            if response.status_code in REDIRECTS:
                if hop == 3:
                    raise AcquisitionError("provider_response", reason="redirect_limit_exceeded")
                url = _download_redirect(response)
                # Strip the credential on every redirect, including same-host redirects.
                headers = {}
                continue
            await _check_response(response, report=False, api_request=hop == 0)
            if response.headers.get("content-encoding", "identity").lower() != "identity":
                raise AcquisitionError("provider_response", reason="unexpected_download_content_encoding")
            length = response.headers.get("content-length")
            if length is not None:
                if not length.isascii() or not length.isdecimal() or len(length) > 20:
                    raise AcquisitionError("provider_response", reason="invalid_content_length")
                if int(length) > limit:
                    raise AcquisitionError("too_large")
                if int(length) != size:
                    raise AcquisitionError("provider_response", reason="download_length_mismatch")
            total = 0
            async for chunk in response.aiter_raw(chunk_size=64 * 1024):
                total += len(chunk)
                if total > limit:
                    raise AcquisitionError("too_large")
                if total > size:
                    raise AcquisitionError("provider_response", reason="download_size_mismatch")
                target.write(chunk)
            if total != size:
                raise AcquisitionError("provider_response", reason="download_size_mismatch")
            return


@asynccontextmanager
async def _provider_client(
    state: FeatureState, request_timeout: float | None = None, *, job_id: str = "-", digest: str = "-",
):
    deadline = min(request_timeout, state.options.timeout) if request_timeout else state.options.timeout
    headers = {"x-apikey": state.credential.get_secret_value()}
    # HTTPX request logs can include signed URLs and HTTP core tracing can include headers.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    try:
        async with asyncio.timeout(deadline):
            timeout = httpx.Timeout(deadline, connect=settings.virustotal_connect_timeout)
            try:
                client = httpx.AsyncClient(
                    timeout=timeout, headers={"Accept-Encoding": "identity"},
                    verify=True, trust_env=True, follow_redirects=False,
                )
            except (ssl.SSLError, OSError) as error:
                logger.warning(
                    "virustotal job=%s hash=%s operation=client_setup error=tls_verification exception=%s",
                    job_id, digest, type(error).__name__,
                )
                raise AcquisitionError("tls_verification", reason="trust_configuration") from None
            except (ValueError, httpx.InvalidURL) as error:
                logger.warning(
                    "virustotal job=%s hash=%s operation=client_setup error=proxy_failure exception=%s",
                    job_id, digest, type(error).__name__,
                )
                raise AcquisitionError("proxy_failure", reason="proxy_configuration") from None
            async with client:
                yield client, headers
    except TimeoutError:
        raise AcquisitionError("timeout", reason="provider_deadline") from None


async def test_connection(state: FeatureState) -> None:
    if state.credential_unavailable:
        raise AcquisitionError(state.credential_error or "credential_unavailable")
    if not state.configured:
        raise AcquisitionError("missing_credentials")
    # The SHA-256 of the empty file is a harmless, fixed metadata probe.
    digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    async with _provider_client(state, 15, digest=digest) as (client, headers):
        await _report(client, headers, "sha256", digest, "-", probe=True)


@asynccontextmanager
async def acquire_virustotal(kind: str, digest: str, state: FeatureState, *, job_id: str):
    check_available(state)
    limit = state.options.effective_max_bytes
    with TemporaryFile(mode="w+b", dir=settings.storage_path) as target:
        async with _provider_client(state, job_id=job_id, digest=digest) as (client, headers):
            sha256, size = await _report(client, headers, kind, digest, job_id)
            if size > limit:
                raise AcquisitionError("too_large")
            working_space = state.options.concurrency * (3 * limit + 1024**2)
            if disk_usage(settings.storage_path).free < settings.virustotal_disk_reserve_bytes + working_space:
                raise AcquisitionError("insufficient_storage")
            await _download(client, sha256, headers, target, size, limit, job_id=job_id, digest=digest)
        target.seek(0)
        yield UploadFile(target, filename=sha256), sha256
