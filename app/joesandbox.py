"""JoeSandbox submission and metadata operations."""
import asyncio
import logging
import re
import ssl
import unicodedata
from typing import BinaryIO

import httpx
from sqlalchemy.orm import Session

from .config import settings
from .models import JoeSandboxSubmission
from .virustotal import AcquisitionError, _log_media_type, _network_code, _read_json


logger = logging.getLogger("uvicorn.error.dropzone.joesandbox")

# Error names published by the JoeSandbox SDK. Unknown codes are shown numerically.
REJECTION_DESCRIPTIONS = {
    2: "Missing parameter.",
    3: "Invalid parameter.",
    5: "The provider reports that its server is offline.",
    6: "The provider reported an internal server error.",
    8: "Unknown endpoint.",
}
CORRELATION_HEADERS = ("x-request-id", "x-correlation-id", "request-id", "correlation-id")
CORRELATION_ID = re.compile(
    r"(?:[a-fA-F0-9]{16,64}|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}"
    r"|(?:req|corr|request|correlation)[-_][a-zA-Z0-9_-]{1,48})"
)

PROVIDER_MESSAGE_LIMIT = 240
# Cut the remaining text at a sensitive marker so unquoted paths and values
# containing spaces can be withheld together.
SENSITIVE_PROVIDER_TEXT = re.compile(
    r"""(?ix)
    \b(?:api[\s_-]*key|key|archive[\s_-]*password|pass(?:word|phrase|wd)|pwd|secret|
          token|credentials?|authorization|bearer|cookie|session[\s_-]*id|
          user(?:name)?|(?:user[\s_-]+)?e[\s_-]*mail|host|sha(?:1|256)|md5|(?:file[\s_-]+)?path|
          file[\s_-]*name|file[\s_-]*contents|sample[\s_-]*contents)
    \s*(?:[:=]|\bis\b) |
    \b(?:bearer|basic)\s+ |
    \b(?:archive\s+password|api\s+key|access\s+token)\s+(?:['"]|provided\s*[:=]) |
    [\w.+-]+@[\w.-]+ |
    (?<!\w)' | ["`@%<>\[\]{}] |
    \b[\w-]+(?:\.[\w-]+)+\b |
    \b[\w+=-]{20,}\b
    """
)


class JoeSandboxError(Exception):
    def __init__(self, code: str, message: str, status: int = 502):
        self.code = code
        self.status = status
        super().__init__(message)


def https_url(value: str) -> httpx.URL | None:
    if not value or len(value) > 2048 or not value.isascii() or re.search(r'[\x00-\x20\x7f\\?#]', value):
        return None
    try:
        url = httpx.URL(value)
        if url.scheme == "https" and url.host and not url.userinfo and "@" not in value.split("/")[2]:
            return url
    except (httpx.InvalidURL, IndexError):
        pass
    return None


def submission_terms_url(api_url: str) -> str | None:
    service = https_url(api_url)
    if service is None:
        return None
    if service.host in {"www.joesandbox.com", "joesandbox.com"}:
        return "https://www.joesandbox.com/tandc"
    if service.host == "jbxcloud.joesecurity.org" or settings.joesandbox_accept_terms:
        return "https://jbxcloud.joesecurity.org/download/termsandconditions.pdf"
    return None


def analysis_link(api_url: str, analysis_id: str, value: str) -> str | None:
    service, link = https_url(api_url), https_url(value)
    if service is None or link is None or (service.host, service.port) != (link.host, link.port):
        return None
    if not re.fullmatch(r"[a-zA-Z0-9-]{1,64}", analysis_id):
        return None
    # Accept a provider-confirmed analysis page or analysis HTML view for this WebID.
    base = service.path.removesuffix("/api")
    path = rf"{re.escape(base)}/analysis/{re.escape(analysis_id)}(?:/[0-9]+/html)?/?"
    if re.fullmatch(path, link.path) and link.raw_path == link.path.encode("ascii", errors="replace"):
        return str(link)
    return None


def _sanitize_provider_message(value: object, credential: str) -> str:
    if not isinstance(value, str):
        return ""

    # Normalize before matching so invisible formatting cannot split a
    # credential, path, or sensitive field label.
    normalized = unicodedata.normalize("NFKC", value)
    message = "".join(
        " " if character.isspace() else character
        for character in normalized
        if character.isspace() or not unicodedata.category(character).startswith("C")
    )
    if credential:
        normalized_key = unicodedata.normalize("NFKC", credential)
        message = re.sub(re.escape(normalized_key), "[redacted]", message, flags=re.IGNORECASE)
    message = " ".join(message.split())
    marker = SENSITIVE_PROVIDER_TEXT.search(message)
    prefix = message[:marker.start()].rstrip(" :='\"") if marker else message
    # An unlabeled path can contain spaces, so its starting position is
    # ambiguous. Withhold the description if one remains in the prefix.
    if "/" in prefix or "\\" in prefix:
        return "[redacted]"
    if marker:
        message = f"{prefix} [redacted]" if prefix else "[redacted]"
    if len(message) > PROVIDER_MESSAGE_LIMIT:
        message = message[:PROVIDER_MESSAGE_LIMIT - 1].rstrip() + "…"
    return message


def _log_submission_rejection(response: httpx.Response, credential: str) -> tuple[int | None, str]:
    payload = None
    json_state = "not_inspected"
    if not response.extensions.get("dropzone_body_not_inspected"):
        try:
            payload = response.json()
            json_state = "valid"
        except (ValueError, RecursionError):
            json_state = "invalid"

    errors = payload.get("errors") if isinstance(payload, dict) else None
    has_errors_array = isinstance(errors, list)
    first_error = errors[0] if has_errors_array and errors else None
    code = first_error.get("code") if isinstance(first_error, dict) else None
    if type(code) is not int or not 0 <= code <= 999999 or (credential and credential in str(code)):
        code = None

    provider_message = _sanitize_provider_message(
        first_error.get("message") if isinstance(first_error, dict) else None, credential,
    )
    request_id = "-"
    for name in CORRELATION_HEADERS:
        values = response.headers.get_list(name)
        if len(values) == 1 and CORRELATION_ID.fullmatch(values[0]):
            if not credential or credential.casefold() not in values[0].casefold():
                request_id = values[0]
                break

    logger.warning(
        "JoeSandbox submission response http_status=%d provider_error_code=%s "
        "content_type=%s response_json=%s errors_array=%s provider_request_id=%s provider_error_message=%r",
        response.status_code, code if code is not None else "-", _log_media_type(response),
        json_state, str(has_errors_array).lower() if json_state == "valid" else "unknown", request_id,
        provider_message or "-",
    )
    return code, provider_message


def _confirmed_submission_id(response: httpx.Response | None, credential: str) -> str:
    if response is not None and 400 <= response.status_code < 500:
        status = response.status_code
        code, provider_message = _log_submission_rejection(response, credential)
        if status == 429:
            raise JoeSandboxError("quota_or_rate_limit", "JoeSandbox reported a quota or rate limit.", 429)
        if status == 401 or code == 4:
            raise JoeSandboxError("invalid_credentials", "JoeSandbox rejected the API key.")
        if status == 403 or code == 7:
            raise JoeSandboxError("provider_permissions", "The JoeSandbox account lacks submission entitlement.")
        # A timeout response does not establish whether the provider accepted the submission.
        if status != 408:
            diagnostic = f"HTTP {status}"
            if code is not None:
                diagnostic += f", provider error code {code}"
            message = f"JoeSandbox rejected the submission ({diagnostic})."
            if provider_message and provider_message != "[redacted]":
                message += f" {provider_message}"
            elif code in REJECTION_DESCRIPTIONS:
                message += f" {REJECTION_DESCRIPTIONS[code]}"
            raise JoeSandboxError("submission_rejected", message)

    if response is not None and response.is_success:
        try:
            payload = response.json()
            submission_id = payload["data"]["submission_id"]
            if type(submission_id) is int:
                submission_id = str(submission_id)
            if (
                isinstance(submission_id, str)
                and re.fullmatch(r"[a-zA-Z0-9-]{1,128}", submission_id)
                and (not credential or credential not in submission_id)
                and not payload.get("errors")
            ):
                return submission_id
        except (ValueError, KeyError, TypeError, RecursionError):
            pass
    raise JoeSandboxError(
        "submission_outcome_uncertain",
        "JoeSandbox did not confirm the submission. Verify the outcome before retrying.",
    )


def record_confirmed_submission(
    db: Session,
    response: httpx.Response | None,
    *,
    file_id: str,
    system_id: str,
    system_name: str,
    username: str,
    api_url: str,
    credential: str,
    analysis_id: str | int | None = None,
    analysis_url: str | None = None,
) -> JoeSandboxSubmission:
    """Stage metadata from an approved server-side submission response.

    Optional analysis metadata must come from a separate authoritative lookup
    correlated to this submission. The caller owns the transaction. None
    represents a missing response, such as a connection timeout.
    """
    submission_id = _confirmed_submission_id(response, credential)

    webid = str(analysis_id) if type(analysis_id) in {int, str} else ""
    if not re.fullmatch(r"[a-zA-Z0-9-]{1,64}", webid) or (credential and credential in webid):
        webid = ""
    link = None
    if webid and analysis_url and (not credential or credential not in analysis_url):
        link = analysis_link(api_url, webid, analysis_url)

    submission = JoeSandboxSubmission(
        file_id=file_id, submission_id=submission_id, service_url=api_url, analysis_id=webid,
        analysis_url=link or "", system_id=system_id, system_name=system_name,
        username=username, state="confirmed",
    )
    db.add(submission)
    return submission


def _systems(payload: object) -> list[dict[str, str]]:
    if not isinstance(payload, list):
        raise JoeSandboxError("provider_response", "Unexpected JoeSandbox analysis systems response.")
    systems = {}
    for item in payload:
        if isinstance(item, str):
            system_id, name = item, item
        elif isinstance(item, dict):
            system_id = item.get("id", item.get("name"))
            name = item.get("description") or item.get("name")
        else:
            system_id = name = None
        if not isinstance(system_id, str) or not re.fullmatch(r"[^\x00-\x1f\x7f]{1,256}", system_id) or not system_id.strip():
            raise JoeSandboxError("provider_response", "Unexpected JoeSandbox analysis system identifier.")
        if not isinstance(name, str) or not name.strip() or len(name) > 512 or not name.isprintable():
            name = system_id
        systems[system_id] = {"id": system_id, "name": name}
    return list(systems.values())


async def _submission_error_response(response: httpx.Response) -> httpx.Response:
    # Keep only diagnostic headers and a bounded body. Unexpected encodings
    # and oversized bodies can still be diagnosed using the response headers.
    headers = [
        (name, value) for name, value in response.headers.multi_items()
        if name in (*CORRELATION_HEADERS, "content-type")
    ]
    if response.headers.get("content-encoding", "identity").lower() == "identity":
        body = bytearray()
        async for chunk in response.aiter_bytes(chunk_size=64 * 1024):
            if len(body) + len(chunk) > 256 * 1024:
                break
            body.extend(chunk)
        else:
            return httpx.Response(response.status_code, headers=headers, content=bytes(body))
    return httpx.Response(
        response.status_code, headers=headers, extensions={"dropzone_body_not_inspected": True},
    )


async def _post(
    api_url: str, credential: str, endpoint: str, data: dict,
    *, files: dict | None = None,
) -> httpx.Response:
    if not api_url or not credential:
        raise JoeSandboxError("missing_configuration", "Configure a JoeSandbox URL and API key.", 503)
    if not https_url(api_url) or api_url not in settings.joesandbox_api_urls:
        raise JoeSandboxError("unapproved_url", "The JoeSandbox API URL is outside the configured outbound allowlist.", 422)
    # Match the existing outbound integration's TLS, proxy, and transport logging policies.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    try:
        client = httpx.AsyncClient(timeout=10, verify=True, trust_env=True, follow_redirects=False)
    except (ssl.SSLError, OSError):
        raise JoeSandboxError("tls_verification", "DropZone could not load its JoeSandbox TLS trust configuration.") from None
    except (ValueError, httpx.InvalidURL):
        raise JoeSandboxError("proxy_configuration", "DropZone could not initialize the outbound connection.") from None
    try:
        async with client, asyncio.timeout(120 if files else 15):
            async with client.stream(
                "POST", f"{api_url}{endpoint}", data={"apikey": credential, **data}, files=files,
                headers={"Accept": "application/json", "Accept-Encoding": "identity"},
            ) as response:
                status = response.status_code
                if files and 400 <= status < 500:
                    return await _submission_error_response(response)
                try:
                    payload = await _read_json(response, 256 * 1024)
                except AcquisitionError:
                    payload = {}
                try:
                    return httpx.Response(status, json=payload)
                except (ValueError, RecursionError):
                    return httpx.Response(status, json={})
    except (TimeoutError, httpx.RequestError) as error:
        code = "timeout" if isinstance(error, TimeoutError) else _network_code(error)
        if files and code not in {"tls_verification", "tls_failure", "proxy_authentication"}:
            raise JoeSandboxError(
                "submission_outcome_uncertain",
                "The JoeSandbox submission timed out. Verify the outcome before retrying."
                if code == "timeout" else "The JoeSandbox connection ended before confirmation. Verify the outcome before retrying.",
                504 if code == "timeout" else 502,
            ) from None
        message = {
            "timeout": "The JoeSandbox connection timed out.",
            "tls_verification": "DropZone could not verify the JoeSandbox TLS certificate.",
            "tls_failure": "DropZone could not establish a TLS connection to JoeSandbox.",
        }.get(code, "DropZone could not connect to JoeSandbox.")
        raise JoeSandboxError(code, message, 504 if code == "timeout" else 502) from None


async def submit_sample(
    api_url: str, credential: str, system_id: str, filename: str, sample: BinaryIO,
    *, terms_accepted: bool,
) -> httpx.Response:
    return await _post(
        api_url, credential, "/v2/submission/new",
        {
            "systems[]": system_id,
            "accept-tac": "1" if terms_accepted else "0",
            "comments": "MARE DZ",
        },
        files={"sample": (filename, sample, "application/octet-stream")},
    )


async def discover_systems(api_url: str, credential: str) -> list[dict[str, str]]:
    response = await _post(api_url, credential, "/v2/server/systems", {})
    systems = _systems(_lookup_data(response))
    if any(credential in system["id"] or credential in system["name"] for system in systems):
        raise JoeSandboxError("provider_response", "Unexpected JoeSandbox analysis systems response.")
    return systems


def _lookup_data(response: httpx.Response):
    status, payload = response.status_code, response.json()
    if status == 200 and isinstance(payload, dict) and "data" in payload and not payload.get("errors"):
        return payload["data"]
    if status == 429:
        raise JoeSandboxError("quota_or_rate_limit", "JoeSandbox reported a quota or rate limit.", 429)
    try:
        provider_code = payload["errors"][0]["code"]
    except (KeyError, TypeError, IndexError):
        provider_code = None
    if status == 401 or provider_code == 4:
        raise JoeSandboxError("invalid_credentials", "JoeSandbox rejected the API key.")
    if status == 403 or provider_code == 7:
        raise JoeSandboxError("provider_permissions", "The JoeSandbox account lacks access to this operation.")
    if status == 503 or provider_code == 5:
        raise JoeSandboxError("provider_unavailable", "JoeSandbox is temporarily unavailable.", 503)
    raise JoeSandboxError("provider_response", "Unexpected JoeSandbox response. Check the configured API URL.")


def _analysis_identifier(value: object, credential: str) -> str:
    identifier = str(value) if type(value) in {int, str} else ""
    return identifier if re.fullmatch(r"[a-zA-Z0-9-]{1,64}", identifier) and credential not in identifier else ""


async def submission_analysis(
    api_url: str, credential: str, submission_id: str, system_id: str,
) -> tuple[str, str]:
    response = await _post(
        api_url, credential, "/v2/submission/info",
        {"submission_id": submission_id, "include-reverser-analyses": "0"},
    )
    data = _lookup_data(response)
    if (
        not isinstance(data, dict)
        or str(data.get("submission_id")) != submission_id
        or not isinstance(data.get("analyses"), list)
    ):
        raise JoeSandboxError("provider_response", "Unexpected JoeSandbox submission information.")
    candidates = {}
    for entry in data["analyses"]:
        if not isinstance(entry, dict):
            raise JoeSandboxError("provider_response", "Unexpected JoeSandbox analysis information.")
        runs = entry.get("runs") or []
        if runs and not any(isinstance(run, dict) and run.get("system") == system_id for run in runs):
            continue
        webid = _analysis_identifier(entry.get("webid"), credential)
        if webid:
            candidates[webid] = _analysis_identifier(entry.get("analysisid"), credential)
    if len(candidates) != 1:
        return "", ""
    webid, website_id = next(iter(candidates.items()))
    if not website_id:
        return webid, ""
    link = f"{api_url.removesuffix('/api')}/analysis/{website_id}"
    return webid, analysis_link(api_url, website_id, link) or ""


def submission_website(submission: JoeSandboxSubmission, configured_url: str) -> str | None:
    if not submission.analysis_id or not submission.analysis_url:
        return None
    if not submission.service_url:
        return analysis_link(configured_url, submission.analysis_id, submission.analysis_url)
    link = https_url(submission.analysis_url)
    if link and submission.service_url in settings.joesandbox_api_urls:
        match = re.search(r"/analysis/([a-zA-Z0-9-]+)(?:/[0-9]+/html)?/?$", link.path)
        if match:
            return analysis_link(submission.service_url, match[1], submission.analysis_url)
    return None
