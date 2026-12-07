"""JoeSandbox system discovery and confirmed submission metadata."""
import asyncio
import logging
import re
import ssl

import httpx
from sqlalchemy.orm import Session

from .config import settings
from .models import JoeSandboxSubmission
from .virustotal import AcquisitionError, _network_code, _read_json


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


def _confirmed_submission_id(response: httpx.Response | None, credential: str) -> str:
    if response is not None and 400 <= response.status_code < 500:
        status = response.status_code
        try:
            code = response.json()["errors"][0]["code"]
        except (ValueError, KeyError, IndexError, TypeError, RecursionError):
            code = None
        if status == 401 or code == 4:
            raise JoeSandboxError("invalid_credentials", "JoeSandbox rejected the API key.")
        if status == 403 or code == 7:
            raise JoeSandboxError("provider_permissions", "The JoeSandbox account lacks submission entitlement.")
        if status == 429:
            raise JoeSandboxError("quota_or_rate_limit", "JoeSandbox reported a quota or rate limit.", 429)
        # A timeout response does not establish whether the provider accepted the submission.
        if status != 408:
            raise JoeSandboxError("submission_rejected", "JoeSandbox rejected the submission.")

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
        file_id=file_id, submission_id=submission_id, analysis_id=webid,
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


async def discover_systems(api_url: str, credential: str) -> list[dict[str, str]]:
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
        async with client, asyncio.timeout(15):
            async with client.stream(
                "POST", f"{api_url}/v2/server/systems", data={"apikey": credential},
                headers={"Accept": "application/json", "Accept-Encoding": "identity"},
            ) as response:
                status = response.status_code
                if status == 429:
                    raise JoeSandboxError("quota_or_rate_limit", "JoeSandbox reported a quota or rate limit.", 429)
                try:
                    payload = await _read_json(response, 256 * 1024)
                except AcquisitionError:
                    payload = {}
    except (TimeoutError, httpx.RequestError) as error:
        code = "timeout" if isinstance(error, TimeoutError) else _network_code(error)
        message = {
            "timeout": "The JoeSandbox connection timed out.",
            "tls_verification": "DropZone could not verify the JoeSandbox TLS certificate.",
            "tls_failure": "DropZone could not establish a TLS connection to JoeSandbox.",
        }.get(code, "DropZone could not connect to JoeSandbox.")
        raise JoeSandboxError(code, message, 504 if code == "timeout" else 502) from None

    if status == 200 and isinstance(payload, dict):
        systems = _systems(payload.get("data"))
        if any(credential in system["id"] or credential in system["name"] for system in systems):
            raise JoeSandboxError("provider_response", "Unexpected JoeSandbox analysis systems response.")
        return systems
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
