import logging
from dataclasses import replace
import stat
import time
from threading import Event

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select

from test_acquisition import ACQUIRE, CREDENTIAL, SHA256, WEB_ACQUIRE, csrf, issue_token, login, mock_provider, poll
from test_smoke import create_admin
from test_private_file_details import private_link

from app import main, virustotal
from app.config import settings
from app.database import SessionLocal
from app.features import JOESANDBOX, JoeSandboxOptions, feature_state
from app.main import app
from app.models import AuditEvent, FeatureSettings, Role, User
from app.rbac import USER_ROLE
from app.security import hash_password


FEATURES_PAGE = "/account/features"
SAVE = f"{FEATURES_PAGE}/virustotal"
PROBE = f"{SAVE}/test"
TAB = 'href="/?mode=virustotal"'
OPTIONS = {
    "max_bytes": "104857600",
    "timeout": "10",
    "concurrency": "2",
    "queue_limit": "8",
    "anonymous_per_hour": "1",
    "anonymous_global_per_hour": "2",
}


@pytest.fixture(autouse=True)
def clean_feature_state(monkeypatch):
    monkeypatch.setattr(settings, "virustotal_enabled", False)
    monkeypatch.setattr(settings, "virustotal_api_key", SecretStr(""))
    yield
    with SessionLocal() as db:
        row = db.get(FeatureSettings, "virustotal")
        if row:
            db.delete(row)
            db.commit()


def save(client, **values):
    page = client.get(FEATURES_PAGE)
    assert page.status_code == 200
    response = client.post(SAVE, data={"csrf_token": csrf(page), **values})
    assert response.status_code == 200
    assert "Feature settings saved" in response.text
    return response


def test_settings_access_and_credential_lifecycle():
    second_key = "replacement-that-must-never-be-rendered"
    with TestClient(app) as client:
        create_admin()
        assert client.get(FEATURES_PAGE).status_code == 401
        assert client.post(SAVE, data={"credential": CREDENTIAL}).status_code == 401
        login(client)
        assert '<a href="/account/features">Features</a>' in client.get("/account").text
        disabled = client.get(FEATURES_PAGE)
        assert "VirusTotal File Acquisition" in disabled.text
        assert '<a href="/account/features" aria-current="page">Features</a>' in disabled.text
        assert TAB not in client.get("/").text

        save(client, enabled="on", **OPTIONS)
        incomplete = client.get("/?mode=virustotal")
        assert "Configure an authorized API key" in incomplete.text
        assert "data-acquisition-form" not in incomplete.text
        tokens = issue_token(client, "files:acquire")
        data = {"provider": "virustotal", "file_hash": SHA256}
        response = client.post(ACQUIRE, headers=tokens, json=data)
        assert response.json()["detail"]["code"] == "missing_credentials"

        configured = save(client, enabled="on", credential=CREDENTIAL, **OPTIONS)
        assert CREDENTIAL not in configured.text
        assert "API key configured" in configured.text
        assert 'placeholder="Enter a new API key to replace the existing key"' in configured.text
        assert "Leave blank to retain the currently stored API key." in configured.text
        upload = client.get("/")
        assert '<a href="/" aria-current="page">Upload File</a>' in upload.text
        assert TAB in upload.text
        assert "data-acquisition-form" in client.get("/?mode=virustotal").text
        with SessionLocal() as db:
            state = feature_state(db)
            assert state.operational
            row = db.get(FeatureSettings, "virustotal")
            assert CREDENTIAL not in row.options
            assert CREDENTIAL not in row.credential_ref
            secret_file = settings.storage_path / ".feature-secrets" / row.credential_ref
            assert stat.S_IMODE(secret_file.stat().st_mode) == 0o600
            assert stat.S_IMODE(secret_file.parent.stat().st_mode) == 0o700
            assert secret_file.read_text() == CREDENTIAL

        save(client, enabled="on", **{**OPTIONS, "timeout": "11"})
        assert secret_file.exists()
        stale = client.get("/?mode=virustotal")
        save(client)
        assert TAB not in client.get("/").text
        assert client.post(ACQUIRE, headers=tokens, json=data).json()["detail"]["code"] == "disabled"
        assert client.post(WEB_ACQUIRE, data={"file_hash": SHA256, "csrf_token": csrf(stale)}).status_code == 503
        assert secret_file.exists()

    with TestClient(app) as client:
        login(client)
        with SessionLocal() as db:
            state = feature_state(db)
            assert not state.enabled
            assert state.options.timeout == 11
            assert state.credential.get_secret_value() == CREDENTIAL
        save(client, enabled="on")
        assert TAB in client.get("/").text
        replacement = save(client, enabled="on", credential=second_key)
        assert second_key not in replacement.text
        assert not secret_file.exists()
        with SessionLocal() as db:
            assert feature_state(db).credential.get_secret_value() == second_key
        save(client, enabled="on", remove_credential="on")
        assert not list(secret_file.parent.iterdir())
        with SessionLocal() as db:
            events = db.scalars(select(AuditEvent).where(AuditEvent.event_type.like("FEATURE_%"))).all()
            assert {"FEATURE_ENABLED", "FEATURE_DISABLED", "FEATURE_CREDENTIAL_CONFIGURED",
                    "FEATURE_CREDENTIAL_REPLACED", "FEATURE_CREDENTIAL_REMOVED", "FEATURE_LIMITS_CHANGED"} <= {
                event.event_type for event in events
            }
            assert all(CREDENTIAL not in e.detail and second_key not in e.detail for e in events)


def test_environment_precedence_and_report_only_connection_test(monkeypatch):
    monkeypatch.setattr(settings, "virustotal_enabled", True)
    monkeypatch.setattr(settings, "virustotal_api_key", SecretStr(CREDENTIAL))
    calls = []
    code = 200
    original = httpx.AsyncClient

    async def send(request):
        calls.append(request)
        assert request.headers["x-apikey"] == CREDENTIAL
        digest = request.url.path.rsplit("/", 1)[1]
        if code != 200:
            return httpx.Response(code, text=f"sensitive details {CREDENTIAL}")
        return httpx.Response(200, json={"data": {
            "id": digest, "type": "file", "attributes": {"size": 0, "sha256": digest},
        }})

    monkeypatch.setattr(
        virustotal.httpx, "AsyncClient",
        lambda **kwargs: original(transport=httpx.MockTransport(send), **kwargs),
    )
    with TestClient(app) as client:
        create_admin()
        login(client)
        page = client.get(FEATURES_PAGE)
        assert "through the service environment" in page.text
        save(client, enabled="on", **OPTIONS)
        response = client.post(PROBE, data={"csrf_token": csrf(page)})
        assert "Connection successful" in response.text
        assert "Download entitlement was not tested" in response.text
        assert len(calls) == 1 and not calls[0].url.path.endswith("/download")
        code = 429
        response = client.post(PROBE, data={"csrf_token": csrf(page)})
        assert response.json()["code"] == "rate_limited"
        assert TAB in client.get("/").text
        assert CREDENTIAL not in response.text
        code = 401
        response = client.post(PROBE, data={"csrf_token": csrf(page)})
        assert response.json()["code"] == "invalid_credentials"
        assert TAB in client.get("/").text
        save(client, enabled="on", remove_credential="on")
        with SessionLocal() as db:
            assert not feature_state(db).configured


def test_anonymous_ownership_limits_and_live_disable(monkeypatch):
    calls = mock_provider(monkeypatch)
    with TestClient(app) as client:
        create_admin()
        login(client)
        save(client, enabled="on", credential=CREDENTIAL, **OPTIONS)
        administrator_cookie = client.cookies.get("dropzone_session")
        client.cookies.clear()
        assert TAB not in client.get("/").text
        restore_session(client, administrator_cookie)
        save(client, enabled="on", allow_anonymous="on", **OPTIONS)
        administrator_cookie = client.cookies.get("dropzone_session")

        client.cookies.clear()
        page = client.get("/?mode=virustotal")
        assert 'aria-label="Upload modes"' in page.text
        request_data = {"file_hash": SHA256, "csrf_token": csrf(page)}
        response = client.post(WEB_ACQUIRE, data=request_data, follow_redirects=False)
        assert response.status_code == 303
        url = response.headers["location"]
        result = poll(client, url)
        assert "VirusTotal" in result.text
        details_link = private_link(result, "file-details-url")
        download_link = private_link(result, "download-url")
        assert "data-file-delete" not in result.text and "data-joesandbox-open" not in result.text

        def anonymous_joe_config(db, feature_id="virustotal"):
            state = feature_state(db, feature_id)
            if feature_id == JOESANDBOX:
                return replace(
                    state, enabled=True, credential=SecretStr("mock-anonymous-joe-key"), availability="operational",
                    options=JoeSandboxOptions(api_url="https://jbxcloud.joesecurity.org/api", allow_anonymous=True),
                )
            return state

        with monkeypatch.context() as changes:
            changes.setattr(main, "feature_state", anonymous_joe_config)
            allowed = client.get(url)
            assert allowed.text.count("data-joesandbox-dialog") == 1
            assert "data-file-delete" not in allowed.text
            assert "mock-anonymous-joe-key" not in allowed.text
        anonymous_cookie = client.cookies.get("dropzone_session")
        assert len(calls) == 3

        client.cookies.clear()
        stranger = client.get("/?mode=virustotal")
        assert client.get(url).status_code == 404
        assert client.get(details_link).status_code == 200
        assert client.get(download_link).status_code == 200
        denied = client.post(
            WEB_ACQUIRE, data={"file_hash": SHA256, "csrf_token": csrf(stranger)},
            headers={"X-Forwarded-For": "192.0.2.4"},
        )
        assert denied.status_code == 429
        assert "Anonymous acquisition limit reached" in denied.text
        assert client.post(ACQUIRE, json={"provider": "virustotal", "file_hash": SHA256}).status_code == 401

        restore_session(client, administrator_cookie)
        save(client, enabled="on", allow_anonymous="on", **{**OPTIONS, "anonymous_global_per_hour": "1"})
        with_address = TestClient(app, client=("192.0.2.14", 50000))
        try:
            distinct_client = with_address.get("/?mode=virustotal")
            denied = with_address.post(WEB_ACQUIRE, data={"file_hash": SHA256, "csrf_token": csrf(distinct_client)})
            assert denied.status_code == 429
            assert "Anonymous acquisition limit reached" in denied.text
        finally:
            with_address.close()
        save(client, enabled="on", **OPTIONS)
        restore_session(client, anonymous_cookie)
        assert client.post(WEB_ACQUIRE, data=request_data).status_code == 403
        assert client.get(url).status_code == 200

        restore_session(client, administrator_cookie)
        save(client, enabled="on", allow_anonymous="on", **OPTIONS)
        save(client)
        restore_session(client, anonymous_cookie)
        assert TAB not in client.get("/").text
        assert client.post(WEB_ACQUIRE, data=request_data).status_code == 503
        assert client.get(url).status_code == 200
        with SessionLocal() as db:
            assert feature_state(db).options.allow_anonymous


def restore_session(client, cookie):
    client.cookies.clear()
    client.cookies.set("dropzone_session", cookie, domain="testserver.local", path="/")


def test_standard_user_cannot_manage_features_or_inherit_anonymous_access(monkeypatch):
    monkeypatch.setattr(settings, "virustotal_api_key", SecretStr(CREDENTIAL))
    monkeypatch.setattr(settings, "virustotal_enabled", True)
    with TestClient(app) as client:
        create_admin()
        login(client)
        save(client, enabled="on", allow_anonymous="on", **OPTIONS)
        with SessionLocal() as db:
            role = db.scalar(select(Role).where(Role.name == USER_ROLE))
            db.add(User(
                username="standard-feature-test", role_id=role.id,
                password_hash=hash_password("correct-horse-battery-staple"),
            ))
            db.commit()
        client.cookies.clear()
        login(client, "standard-feature-test")
        page = client.get("/")
        assert TAB not in page.text
        assert 'href="/account/features"' not in client.get("/account").text
        assert client.get(FEATURES_PAGE).status_code == 403
        assert client.post(SAVE, data={"credential": "other", "csrf_token": csrf(page)}).status_code == 403
        assert client.post(WEB_ACQUIRE, data={"file_hash": SHA256, "csrf_token": csrf(page)}).status_code == 403



def test_running_job_can_finish_after_disabling_feature(monkeypatch):
    release = Event()
    calls = mock_provider(monkeypatch, pause=release)
    with TestClient(app) as client:
        create_admin()
        login(client)
        save(client, enabled="on", credential=CREDENTIAL, **OPTIONS)
        headers = issue_token(client, "files:acquire")
        payload = {"provider": "virustotal", "file_hash": SHA256}
        accepted = client.post(ACQUIRE, headers=headers, json=payload)
        assert accepted.status_code == 202
        url = accepted.headers["location"]
        try:
            deadline = time.monotonic() + 3
            while not calls and time.monotonic() < deadline:
                time.sleep(0.02)
            assert calls
            assert client.get(url, headers=headers).json()["status"] == "in_progress"
            save(client)
            assert client.post(ACQUIRE, headers=headers, json=payload).json()["detail"]["code"] == "disabled"
        finally:
            release.set()
        assert poll(client, url, headers).json()["status"] == "completed"


def test_unsaved_candidate_and_saved_credentials_are_tested_independently(monkeypatch, caplog):
    candidate = "candidate-key-do-not-persist"
    calls = []
    original = httpx.AsyncClient

    async def send(request):
        credential = request.headers["x-apikey"]
        calls.append(credential)
        if credential == candidate:
            return httpx.Response(401, json={"error": {"code": "WrongCredentialsError", "message": candidate}})
        digest = request.url.path.rsplit("/", 1)[1]
        return httpx.Response(200, json={"data": {
            "id": digest, "type": "file", "attributes": {"size": 0, "sha256": digest},
        }})

    monkeypatch.setattr(
        virustotal.httpx, "AsyncClient",
        lambda **kwargs: original(transport=httpx.MockTransport(send), **kwargs),
    )
    with TestClient(app) as client:
        create_admin()
        login(client)
        payload = {"csrf_token": csrf(client.get(FEATURES_PAGE))}
        missing = client.post(PROBE, data=payload)
        assert missing.json()["code"] == "missing_credentials"
        assert not calls
        result = client.post(PROBE, data={**payload, "credential": candidate})
        assert result.json()["source"] == "candidate"
        assert result.json()["code"] == "invalid_credentials"
        assert candidate not in result.text
        assert "location" not in result.headers
        with SessionLocal() as db:
            assert db.get(FeatureSettings, "virustotal") is None
        assert TAB not in client.get("/").text

        save(client, enabled="on", credential=CREDENTIAL, allow_anonymous="on", **OPTIONS)
        with SessionLocal() as db:
            row = db.get(FeatureSettings, "virustotal")
            original_fields = row.revision, row.options, row.credential_ref
        result = client.post(PROBE, data={**payload, "credential": candidate})
        assert "Unsaved candidate key" in result.json()["message"]
        result = client.post(PROBE, data=payload)
        assert result.json()["source"] == "saved"
        assert result.json()["code"] == "ok"
        assert result.json()["checked_at"].endswith("UTC")
        assert candidate not in result.text and CREDENTIAL not in result.text
        assert calls == [candidate, candidate, CREDENTIAL]
        with SessionLocal() as db:
            row = db.get(FeatureSettings, "virustotal")
            assert (row.revision, row.options, row.credential_ref) == original_fields
            assert row.connection_result is None
            assert feature_state(db).credential.get_secret_value() == CREDENTIAL
            assert feature_state(db).options.allow_anonymous
            assert all(candidate not in e.detail and CREDENTIAL not in e.detail for e in db.scalars(
                select(AuditEvent).where(AuditEvent.event_type == "FEATURE_CONNECTION_TEST")
            ))
        assert candidate not in caplog.text and CREDENTIAL not in caplog.text


def test_unreadable_credential_has_distinct_status_and_error():
    with TestClient(app) as client:
        create_admin()
        login(client)
        save(client, enabled="on", credential=CREDENTIAL, **OPTIONS)
        with SessionLocal() as db:
            ref = db.get(FeatureSettings, "virustotal").credential_ref
        (settings.storage_path / ".feature-secrets" / ref).unlink()
        page = client.get(FEATURES_PAGE)
        assert "Credential storage unavailable" in page.text
        assert client.post(PROBE, data={"csrf_token": csrf(page)}).json()["code"] == "credential_unavailable"
        token = issue_token(client, "files:acquire")
        result = client.post(ACQUIRE, headers=token, json={"provider": "virustotal", "file_hash": SHA256})
        assert result.status_code == 503
        assert result.json()["detail"]["code"] == "credential_unavailable"


def test_ui_saved_key_powers_documented_redirect_and_verified_result(monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger="uvicorn.error.dropzone.virustotal")
    calls = mock_provider(monkeypatch, redirect_host="vtsamples.commondatastorage.googleapis.com")

    def configured_features(db, feature_id="virustotal"):
        state = feature_state(db, feature_id)
        if feature_id == JOESANDBOX:
            return replace(
                state, enabled=True, credential=SecretStr("mock-joe-key"), availability="operational",
                options=JoeSandboxOptions(api_url="https://jbxcloud.joesecurity.org/api"),
            )
        return state

    monkeypatch.setattr(main, "feature_state", configured_features)
    with TestClient(app) as client:
        create_admin()
        with SessionLocal() as db:
            administrator = db.scalar(select(User).where(User.username == "tester"))
            db.add(User(
                username="documented-redirect-admin", role_id=administrator.role_id,
                password_hash=hash_password("correct-horse-battery-staple"),
            ))
            db.commit()
        login(client, "documented-redirect-admin")
        save(client, enabled="on", credential=CREDENTIAL, **OPTIONS)
    with TestClient(app) as client:
        login(client, "documented-redirect-admin")
        page = client.get("/?mode=virustotal")
        assert TAB in page.text
        accepted = client.post(WEB_ACQUIRE, data={"csrf_token": csrf(page), "file_hash": SHA256}, follow_redirects=False)
        assert accepted.status_code == 303
        result = poll(client, accepted.headers["location"])
        assert "<dd>VirusTotal</dd>" in result.text
        assert SHA256 in result.text and 'href="http://testserver/d/' in result.text
        assert private_link(result, "file-details-url").startswith("http://testserver/f/")
        assert "data-file-delete" in result.text and "data-joesandbox-open" in result.text
        assert "mock-joe-key" not in result.text
        assert CREDENTIAL not in result.text
        assert len(calls) == 3
        assert "operation=authorize_download http_status=302" in caplog.text
        assert "operation=signed_download http_status=200" in caplog.text
        assert "private-signed-value" not in caplog.text and CREDENTIAL not in caplog.text
        assert "File download capability verified by a completed acquisition" in client.get(FEATURES_PAGE).text
