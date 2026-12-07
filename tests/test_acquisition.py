import asyncio
import hashlib
import io
import ssl
import time
from pathlib import Path
from threading import Event

import httpx
import pytest

from test_smoke import create_admin

from fastapi.testclient import TestClient
from pydantic import SecretStr
from pyzipper import AESZipFile
from sqlalchemy import select

from app import virustotal
from app.config import settings
from app.database import SessionLocal
from app.main import app
from app.models import AcquisitionJob, AuditEvent, Role, User
from app.rbac import USER_ROLE
from app.security import hash_password


FIXTURE = b"Harmless DropZone test fixture."
MD5 = hashlib.md5(FIXTURE).hexdigest()
SHA1 = hashlib.sha1(FIXTURE).hexdigest()
SHA256 = hashlib.sha256(FIXTURE).hexdigest()
CREDENTIAL = "vt-credential-that-must-never-be-rendered"
ACQUIRE = "/api/v1/files/acquire"
WEB_ACQUIRE = "/upload/acquisitions"


def csrf(response):
    return response.text.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]


def login(client, username="tester"):
    page = client.get("/login")
    response = client.post(
        "/login",
        data={"username": username, "password": "correct-horse-battery-staple", "csrf_token": csrf(page)},
    )
    assert response.status_code == 200


def issue_token(client, *scopes):
    page = client.get("/admin/api")
    response = client.post(
        "/admin/api/tokens",
        data={"label": "acquisition-test", "scopes": list(scopes), "csrf_token": csrf(page)},
    )
    assert response.status_code == 200
    secret = response.text.split('<code class="token-secret">', 1)[1].split("</code>", 1)[0]
    return {"Authorization": f"Bearer {secret}"}


def poll(client, url, headers=None):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        response = client.get(url, headers=headers)
        assert response.status_code == 200
        if headers:
            if response.json()["status"] in ("completed", "failed"):
                return response
        elif "data-acquisition-pending" not in response.text:
            return response
        time.sleep(0.05)
    pytest.fail("Acquisition did not finish")


@pytest.fixture
def enabled(monkeypatch):
    monkeypatch.setattr(settings, "virustotal_enabled", True)
    monkeypatch.setattr(settings, "virustotal_api_key", SecretStr(CREDENTIAL))


def mock_provider(monkeypatch, *, content=FIXTURE, report_status=200, download_status=200,
                  size=None, redirect_host="storage.googleapis.com", timeout=False, disconnect=False,
                  pause=None, report_body=None, report_media=None, download_error=None,
                  network_error=None, downloadable=None, signed_media=None):
    calls = []
    original_client = httpx.AsyncClient

    async def send(request):
        calls.append(request)
        while pause is not None and not pause.is_set():
            await asyncio.sleep(0.01)
        if network_error == "proxy":
            raise httpx.ProxyError("proxy credentials must not appear", request=request)
        if network_error == "proxy_auth":
            raise httpx.ProxyError("407 proxy credentials must not appear", request=request)
        if network_error == "tls":
            try:
                raise ssl.SSLCertVerificationError("TLS private detail")
            except ssl.SSLCertVerificationError as error:
                raise httpx.ConnectError("sensitive provider detail", request=request) from error
        if timeout:
            raise httpx.ReadTimeout("sensitive provider detail", request=request)
        if request.url.host == "www.virustotal.com":
            assert request.headers["x-apikey"] == CREDENTIAL
            assert request.url.scheme == "https"
            if request.url.path.endswith("/download"):
                if download_status != 200:
                    return httpx.Response(download_status, json=download_error)
                return httpx.Response(302, headers={
                    "location": f"https://{redirect_host}/signed-url?Signature=private-signed-value",
                })
            if report_body is not None:
                return httpx.Response(report_status, content=report_body, headers={"content-type": report_media})
            if report_status != 200:
                return httpx.Response(report_status, text="sensitive provider detail")
            return httpx.Response(200, json={
                "data": {
                    "id": SHA256, "type": "file",
                    "attributes": {
                        "size": len(FIXTURE) if size is None else size,
                        "md5": MD5, "sha1": SHA1, "sha256": SHA256, "downloadable": downloadable,
                    },
                },
            })
        assert request.url.host == redirect_host
        assert "x-apikey" not in request.headers
        if disconnect:
            class BrokenStream(httpx.AsyncByteStream):
                async def __aiter__(self):
                    yield b"x" * (64 * 1024)
                    raise httpx.ReadError("sensitive provider detail", request=request)

            return httpx.Response(200, stream=BrokenStream())
        headers = {"content-type": signed_media} if signed_media else {}
        return httpx.Response(200, headers=headers, stream=httpx.ByteStream(content))

    def client(**kwargs):
        return original_client(transport=httpx.MockTransport(send), **kwargs)

    monkeypatch.setattr(virustotal.httpx, "AsyncClient", client)
    return calls


@pytest.mark.parametrize(("value", "kind"), [(MD5, "md5"), (SHA1, "sha1"), (SHA256, "sha256")])
def test_hash_normalization(value, kind):
    assert virustotal.normalize_hash(f"  {value.upper()} ") == (kind, value)
    with pytest.raises(virustotal.AcquisitionError, match="hexadecimal"):
        virustotal.normalize_hash("z" * len(value))


def test_web_and_api_acquire_and_reuse(enabled, monkeypatch):
    calls = mock_provider(
        monkeypatch, redirect_host="vtsamples.commondatastorage.googleapis.com", signed_media="application/json",
    )
    with TestClient(app) as client:
        create_admin()
        login(client)
        page = client.get("/")
        assert '<a href="/" aria-current="page">Upload File</a>' in page.text
        assert '<form action="/upload"' in page.text
        local = client.post(
            "/upload", data={"csrf_token": csrf(page)}, files={"sample": ("local.txt", FIXTURE)},
        )
        assert local.status_code == 200
        assert "<dd>Local Upload</dd>" in local.text
        vt = client.get("/?mode=virustotal")
        assert '<a href="/?mode=virustotal" aria-current="page">' in vt.text
        assert CREDENTIAL not in vt.text
        response = client.post(
            WEB_ACQUIRE, data={"file_hash": f" {MD5.upper()} ", "csrf_token": csrf(vt)}, follow_redirects=False,
        )
        assert response.status_code == 303
        result = poll(client, response.headers["location"])
        assert "<dd>VirusTotal</dd>" in result.text
        assert all(digest in result.text for digest in (MD5, SHA1, SHA256))
        assert "Password-protected ZIP" in result.text
        assert 'data-copy-target="download-url"' in result.text
        assert 'href="http://testserver/d/' in result.text
        assert 'href="http://testserver/f/' in result.text
        assert 'data-copy-target="file-details-url"' in result.text
        assert "local.txt" not in result.text
        assert ">DOWNLOAD</a>" in result.text
        assert "data-file-delete" in result.text
        detail_url = result.text.split('data-joesandbox-history="', 1)[1].split('"', 1)[0]
        details = client.get(detail_url)
        assert f'href="{detail_url}/download"' in result.text and f'href="{detail_url}/download"' in details.text
        assert f'action="{detail_url}/delete"' in result.text and f'action="{detail_url}/delete"' in details.text
        assert "data-joesandbox-open" not in result.text
        assert CREDENTIAL not in result.text

        token = issue_token(client, "files:acquire", "files:read")
        other_token = issue_token(client, "files:acquire")
        accepted = client.post(ACQUIRE, headers=token, json={"provider": "virustotal", "file_hash": SHA1})
        assert accepted.status_code == 202
        assert accepted.headers["location"] == accepted.json()["status_url"]
        assert accepted.json()["status"] == "pending"
        assert client.get(accepted.headers["location"], headers=other_token).status_code == 404
        finished = poll(client, accepted.headers["location"], token)
        assert CREDENTIAL not in finished.text
        job = finished.json()
        assert job["status"] == "completed"
        record = job["file"]
        assert (record["md5"], record["sha1"], record["sha256"]) == (MD5, SHA1, SHA256)
        assert record["is_archived"] is True
        assert record["download_url"].startswith("http://testserver/api/v1/files/")
        assert "public_download_path" not in record
        downloaded = client.get(record["download_url"], headers=token)
        assert downloaded.status_code == 200
        with AESZipFile(io.BytesIO(downloaded.content)) as archive:
            assert archive.read(SHA256, pwd=b"infected") == FIXTURE
        assert client.get(record["download_url"], headers=other_token).status_code == 403
        assert len(calls) == 6  # Web and API principals have separate visibility.

        reused = client.post(ACQUIRE, headers=token, json={"provider": "virustotal", "file_hash": SHA256})
        assert reused.status_code == 202
        assert reused.json()["status"] == "completed"
        assert reused.json()["file"]["id"] == record["id"]
        assert len(calls) == 6
        with SessionLocal() as db:
            events = db.scalars(select(AuditEvent).where(AuditEvent.event_type.like("ACQUISITION_%"))).all()
            assert {"ACQUISITION_REQUESTED", "ACQUISITION_COMPLETED", "ACQUISITION_REUSED"} <= {
                event.event_type for event in events
            }
            assert any(f"origin=web source=virustotal hash={MD5}" in e.detail for e in events)
            assert any(f"origin=api source=virustotal hash={SHA1}" in e.detail for e in events)
            assert all(CREDENTIAL not in event.detail for event in events)


def test_disabled_missing_credentials_and_access(monkeypatch):
    calls = mock_provider(monkeypatch)
    monkeypatch.setattr(settings, "virustotal_enabled", False)
    monkeypatch.setattr(settings, "virustotal_api_key", SecretStr(""))
    payload = {"provider": "virustotal", "file_hash": SHA256}

    with TestClient(app) as client:
        create_admin()
        assert client.post(ACQUIRE, json=payload).status_code == 401
        assert client.post(WEB_ACQUIRE, data={"file_hash": SHA256, "csrf_token": "bad"}).status_code == 401
        login(client)
        assert "Download from VirusTotal" not in client.get("/").text
        token = issue_token(client, "files:acquire")
        wrong_scope = issue_token(client, "files:write")
        denied = client.post(ACQUIRE, headers=wrong_scope, json=payload)
        assert denied.status_code == 403
        assert denied.json()["detail"]["code"] == "permission_denied"
        response = client.post(ACQUIRE, headers=token, json=payload)
        assert response.status_code == 503
        assert response.json()["detail"]["code"] == "disabled"

        monkeypatch.setattr(settings, "virustotal_enabled", True)
        response = client.post(ACQUIRE, headers=token, json=payload)
        assert response.status_code == 503
        assert response.json()["detail"]["code"] == "missing_credentials"
        response = client.post(ACQUIRE, headers=token, json={**payload, "file_hash": "not-a-hash"})
        assert response.status_code == 422
        assert response.json()["detail"]["code"] == "invalid_hash"
        assert calls == []

        with SessionLocal() as db:
            role = db.scalar(select(Role).where(Role.name == USER_ROLE))
            db.add(User(
                username="acquisition-denied-user", role_id=role.id,
                password_hash=hash_password("correct-horse-battery-staple"),
            ))
            db.commit()

        client.cookies.clear()
        login(client, "acquisition-denied-user")
        page = client.get("/?mode=virustotal")
        assert "Download from VirusTotal" not in page.text
        denied = client.post(WEB_ACQUIRE, data={"file_hash": SHA256, "csrf_token": csrf(page)})
        assert denied.status_code == 403


@pytest.mark.parametrize(("options", "code"), [
    ({"report_status": 404}, "not_found"),
    ({"report_status": 401}, "invalid_credentials"),
    ({"download_status": 404}, "content_unavailable"),
    ({"download_status": 403}, "provider_permissions"),
    ({"download_status": 429}, "rate_limited"),
    ({"timeout": True}, "timeout"),
    ({"size": 101 * 1024 * 1024}, "too_large"),
    ({"content": b"x" * len(FIXTURE)}, "hash_mismatch"),
    ({"redirect_host": "untrusted.test"}, "provider_response"),
    ({"disconnect": True, "size": 128 * 1024}, "provider_unreachable"),
    ({"downloadable": False}, "content_unavailable"),
    ({"download_status": 429, "download_error": {"error": {"code": "QuotaExceededError", "message": CREDENTIAL}}}, "quota_exhausted"),
    ({"download_status": 429, "download_error": {"error": {"code": "TooManyRequestsError"}}}, "rate_limited"),
    ({"report_body": b'{"data": ["unexpected"]}', "report_media": "application/json"}, "provider_response"),
    ({"report_body": b'not valid json', "report_media": "application/json"}, "provider_response"),
    ({"report_status": 403, "report_body": b"<html>proxy error</html>", "report_media": "text/html"}, "provider_response"),
    ({"report_body": b'{"data": {}}', "report_media": "application/octet-stream"}, "provider_response"),
    ({"network_error": "proxy"}, "proxy_failure"),
    ({"network_error": "proxy_auth"}, "proxy_authentication"),
    ({"network_error": "tls"}, "tls_verification"),
])
def test_provider_failures_never_publish(enabled, monkeypatch, caplog, options, code):
    mock_provider(monkeypatch, **options)
    with TestClient(app) as client:
        create_admin()
        login(client)
        headers = issue_token(client, "files:acquire")
        before = set(Path(settings.storage_path).iterdir())
        accepted = client.post(
            ACQUIRE, headers=headers, json={"provider": "virustotal", "file_hash": SHA256},
        )
        assert accepted.status_code == 202
        terminal = poll(client, accepted.headers["location"], headers)
        assert terminal.json()["status"] == "failed"
        assert terminal.json()["error"]["code"] == code
        assert terminal.json()["file"] is None
        assert CREDENTIAL not in terminal.text
        assert CREDENTIAL not in caplog.text
        assert "private-signed-value" not in caplog.text
        assert "proxy credentials must not appear" not in caplog.text
        assert "TLS private detail" not in caplog.text
        assert f"job={accepted.json()['id']}" in caplog.text
        assert f"error={code}" in caplog.text
        assert "sensitive provider detail" not in terminal.text
        assert set(Path(settings.storage_path).iterdir()) == before
        with SessionLocal() as db:
            event = db.scalar(
                select(AuditEvent).where(AuditEvent.event_type == "ACQUISITION_FAILED")
                .order_by(AuditEvent.id.desc()).limit(1)
            )
            assert f"outcome={code}" in event.detail


def test_interrupted_job_recovers_on_restart(enabled):
    with TestClient(app):
        create_admin()
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.username == "tester"))
            job = AcquisitionJob(
                provider="virustotal", requested_hash=SHA256, hash_type="sha256",
                user_id=user.id, username=user.username, status="in_progress",
            )
            db.add(job)
            db.commit()
            job_id = job.id
        partial = settings.storage_path / f".{job_id}.incoming"
        partial.write_bytes(b"partial")
    with TestClient(app) as client:
        login(client)
        response = client.get(f"{WEB_ACQUIRE}/{job_id}")
        assert response.status_code == 200
        assert "The acquisition was interrupted" in response.text
        assert not partial.exists()


def test_active_job_deduplication_and_capacity_limits(enabled, monkeypatch):
    pause = Event()
    monkeypatch.setattr(settings, "virustotal_queue_limit", 1)
    calls = mock_provider(monkeypatch, pause=pause)
    with TestClient(app) as client:
        create_admin()
        with SessionLocal() as db:
            role = Role(name="Acquisition API test", permissions="api,acquire")
            db.add(role)
            db.flush()
            db.add(User(
                username="acquisition-second-owner", role_id=role.id,
                password_hash=hash_password("correct-horse-battery-staple"),
            ))
            db.commit()
        login(client, "acquisition-second-owner")
        other_headers = issue_token(client, "files:acquire")
        client.cookies.clear()
        login(client)
        headers = issue_token(client, "files:acquire")
        payload = {"provider": "virustotal", "file_hash": SHA256}
        try:
            accepted = client.post(ACQUIRE, headers=headers, json=payload)
            assert accepted.status_code == 202
            duplicate = client.post(ACQUIRE, headers=headers, json=payload)
            assert duplicate.status_code == 202
            assert duplicate.json()["id"] == accepted.json()["id"]
            other_hash = client.post(ACQUIRE, headers=headers, json={**payload, "file_hash": MD5})
            assert other_hash.status_code == 429
            assert other_hash.json()["detail"]["code"] == "user_busy"
            other_user = client.post(ACQUIRE, headers=other_headers, json=payload)
            assert other_user.status_code == 429
            assert other_user.json()["detail"]["code"] == "queue_full"
        finally:
            pause.set()
        assert poll(client, accepted.headers["location"], headers).json()["status"] == "completed"
        assert len(calls) == 3


def test_storage_error_is_correlated_and_never_publishes(enabled, monkeypatch, caplog):
    from app import acquisition

    mock_provider(monkeypatch)

    def storage_failure(*args):
        raise OSError("local storage detail")

    monkeypatch.setattr(acquisition, "register_upload", storage_failure)
    with TestClient(app) as client:
        create_admin()
        login(client)
        headers = issue_token(client, "files:acquire")
        before = set(Path(settings.storage_path).iterdir())
        accepted = client.post(ACQUIRE, headers=headers, json={"provider": "virustotal", "file_hash": SHA256})
        result = poll(client, accepted.headers["location"], headers).json()
        assert result["error"]["code"] == "ingestion_failed"
        assert result["file"] is None
        assert f"job={result['id']}" in caplog.text
        assert "stage=registration error=ingestion_failed" in caplog.text
        assert "local storage detail" not in caplog.text
        assert set(Path(settings.storage_path).iterdir()) == before
