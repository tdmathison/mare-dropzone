import asyncio
import base64
import logging
import ssl
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import delete, inspect, select

from test_acquisition import csrf, issue_token, login
from test_smoke import create_admin

from app.config import settings
from app.database import SessionLocal, engine
from app.features import feature_state
from app.main import app
from app.models import AuditEvent, FeatureSettings, SandboxRefreshLease, Role, SandboxAnalysis, SandboxDiscovery, SandboxEnvironmentCatalog, StoredFile, User
from app.rbac import USER_ROLE
from app.sandbox import update_provider_status
from app.sandbox_provider import Discovery, Environment, JOE, JOE_CLOUD, PROVIDERS, JoeOptions, JoeSandbox, ProviderError
from app.sandbox_requests import catalog_context, migrate_sandbox_status, store_catalog
from app.security import hash_password

KEY = "harmless-joe-fixture-key"
SAVE = "/account/features/joesandbox"
CANDIDATE = "harmless-unsaved-fixture-key"


@pytest.fixture(autouse=True)
def sandbox_settings(monkeypatch):
    monkeypatch.setattr(settings, "feature_encryption_key", SecretStr(base64.urlsafe_b64encode(b"k" * 32).decode()))
    yield
    with SessionLocal() as db:
        db.execute(delete(SandboxDiscovery))
        db.execute(delete(SandboxEnvironmentCatalog))
        db.execute(delete(SandboxAnalysis))
        db.execute(delete(SandboxRefreshLease))
        db.execute(delete(AuditEvent).where(AuditEvent.event_type == "SANDBOX_ANONYMOUS_REQUESTED"))
        db.execute(delete(FeatureSettings).where(FeatureSettings.feature_id == JOE))
        db.commit()


def save(client, **options):
    page = client.get("/account/features")
    assert page.status_code == 200
    return client.post(SAVE, data={"csrf_token": csrf(page), "endpoint": JOE_CLOUD, **options})


def seed_catalog(environments=(Environment(id="fixture-system", name="Harmless test system"),)):
    with SessionLocal() as db:
        store_catalog(db, catalog_context(JOE, JOE_CLOUD, SecretStr(KEY)), JOE, Discovery(True, environments))
        db.commit()


def test_joe_configuration_is_encrypted_and_survives_restart():
    with TestClient(app) as client:
        create_admin()
        login(client)
        with SessionLocal() as db:
            assert not feature_state(db, JOE).enabled
        assert "JoeSandbox Integration" in client.get("/account/features").text
        assert 'href="/sandbox"' not in client.get("/").text
        seed_catalog()
        result = save(client, enabled="on", credential=KEY, default_platform="fixture-system")
        assert result.status_code == 200
        assert KEY not in result.text
        assert "Configured. Leave blank" in result.text
        with SessionLocal() as db:
            ref = db.get(FeatureSettings, JOE).credential_ref
        secret = settings.storage_path / ".feature-secrets" / ref
        assert KEY.encode() not in secret.read_bytes()
        assert secret.stat().st_mode & 0o777 == 0o600
        save(client, default_platform="fixture-system")
        assert 'href="/sandbox"' not in client.get("/").text
    with TestClient(app) as client:
        login(client)
        with SessionLocal() as db:
            state = feature_state(db, JOE)
            assert not state.enabled
            assert state.options.default_platform == "fixture-system"
            assert state.credential.get_secret_value() == KEY
        assert save(client, enabled="on", default_platform="fixture-system").status_code == 200
        assert 'href="/sandbox"' in client.get("/").text
        assert save(client, enabled="on", remove_credential="on").status_code == 200
        assert not secret.exists()


def test_probe_only_reads_provider_and_preserves_draft(monkeypatch):
    requests = []
    original = httpx.AsyncClient

    async def provider(request):
        params = parse_qs(request.content.decode())
        requests.append((request.method, request.url.path, params))
        if params == {"apikey": ["wrong-key"]}:
            return httpx.Response(401, json={"errors": [{"code": 4, "message": "private upstream detail"}]})
        return httpx.Response(200, json={"data": {"version": "fixture"} if request.url.path.endswith("/info")
                                        else [{"name": "fixture-system", "description": "Fixture system"}, {"id": "bad id"}, params["apikey"][0]]})

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: original(transport=httpx.MockTransport(provider), **kwargs))
    with TestClient(app) as client:
        create_admin()
        login(client)
        form = {"csrf_token": csrf(client.get("/account/features")), "endpoint": JOE_CLOUD}
        result = client.post(f"{SAVE}/test", data={**form, "credential": CANDIDATE, "default_platform": "fixture-system"})
        assert result.json()["code"] == "ok"
        assert result.json()["credential_source"] == "entered" and CANDIDATE not in result.text
        with SessionLocal() as db:
            assert db.get(FeatureSettings, JOE) is None
        result = client.post(f"{SAVE}/test", data={**form, "credential": "wrong-key"})
        assert result.json()["code"] == "invalid_credentials" and "private upstream detail" not in result.text
        assert client.post(f"{SAVE}/test", data={**form, "credential": KEY}).json()["code"] == "ok"
        assert save(client, enabled="on", credential=KEY, default_platform="fixture-system").status_code == 200
        result = client.post(f"{SAVE}/test", data={**form, "default_platform": "fixture-system"})
        assert result.json()["code"] == "ok"
        assert KEY not in result.text and "Discovered 1 analysis system" in result.text
        assert result.json()["credential_source"] == "saved"
        headers = issue_token(client, "sandbox:read")
        card = client.get("/api/v1/sandbox/providers", headers=headers).json()["items"][0]
        assert card["platforms"] == ["fixture-system"]
        assert card["capabilities"]["submission_entitlement"] == "unverified"
        assert card["capabilities"]["sample_submission"] is False
        assert all(method == "POST" and path in {"/api/v2/server/info", "/api/v2/server/systems"}
                   for method, path, _ in requests)


def test_sandbox_history_permissions_and_api():
    with TestClient(app) as client:
        assert {"sandbox_analyses", "sandbox_discovery"} <= set(inspect(engine).get_table_names())
        assert client.get("/sandbox").status_code == 401
        assert client.get("/api/v1/sandbox/providers").status_code == 401
        create_admin()
        login(client)
        assert save(client, enabled="on", credential=KEY).status_code == 200
        with SessionLocal() as db:
            file = StoredFile(original_filename="joe-fixture.txt", stored_filename="joe-fixture.sample",
                              size=4, md5="a" * 32, sha1="b" * 40, sha256="c" * 64,
                              download_token="sandbox-fixture-token", is_archived=False)
            db.add(file)
            db.flush()
            analysis = SandboxAnalysis(file_id=file.id, provider=JOE, platform="fixture", status="queued",
                                       requested_by="tester", report_reference="12345")
            other = SandboxAnalysis(file_id=file.id, provider=JOE, platform="other", requested_by="tester",
                                    status="queued", report_reference="https://untrusted.example/secret")
            update_provider_status(analysis, "running")
            update_provider_status(analysis, "finished")
            assert analysis.completed_at is not None
            with pytest.raises(ValueError):
                update_provider_status(analysis, "pending")
            role = db.scalar(select(Role).where(Role.name == USER_ROLE))
            db.add(User(username="sandbox-no-access", role_id=role.id,
                        password_hash=hash_password("correct-horse-battery-staple")))
            db.add_all((analysis, other))
            db.commit()
            file_id, analysis_id, other_id = file.id, analysis.id, other.id
        dashboard = client.get("/sandbox", params={"q": "joe-fixture", "status": "completed"})
        assert dashboard.status_code == 200
        assert 'href="/sandbox" aria-current="page"' in dashboard.text
        assert "12345" in dashboard.text and "untrusted.example" not in dashboard.text
        assert "Sandbox Analysis" in client.get(f"/admin/files/{file_id}").text
        reader = issue_token(client, "sandbox:read", "files:read")
        reporter = issue_token(client, "sandbox:read", "sandbox:reports", "files:read")
        provider_only = issue_token(client, "sandbox:read")
        url = f"/api/v1/files/{file_id}/analyses"
        assert client.get(url, headers=provider_only).status_code == 403
        assert client.get(url, headers=reader).json()["total"] == 2
        assert client.get(url, headers=reader).json()["items"][0]["report_reference"] is None
        assert client.get(f"/api/v1/sandbox/analyses/{analysis_id}", headers=reporter).json()["report_reference"] == "12345"
        assert client.get(f"/api/v1/sandbox/analyses/{other_id}", headers=reporter).json()["report_reference"] is None
        assert client.post("/api/v1/sandbox/analyses", headers={**reporter, "Idempotency-Key": "read-only-scope-test"},
                           json={"file_id": file_id, "provider": JOE, "environment_id": "fixture", "authorized": True}
                           ).status_code == 403
        save(client)
        assert client.get(url, headers=reader).json()["total"] == 2
        assert 'href="/sandbox"' not in client.get("/").text
        client.cookies.clear()
        login(client, "sandbox-no-access")
        assert client.get("/sandbox").status_code == 403
        assert client.get("/account/features").status_code == 403
        assert "Sandbox Analysis" not in client.get(f"/admin/files/{file_id}").text
        assert PROVIDERS[JOE].normalize_status("unrecognized") == "unknown"


def test_sandbox_migration_preserves_existing_files(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from app.database import Base

    database = create_engine(f"sqlite:///{tmp_path / 'legacy.db'}")
    with database.begin() as connection:
        Base.metadata.create_all(connection, tables=[
            table for table in Base.metadata.sorted_tables
            if table.name not in {"sandbox_analyses", "sandbox_discovery"}
        ])
    with Session(database) as db:
        record = StoredFile(original_filename="legacy.txt", stored_filename="legacy.sample", size=1,
                            md5="1" * 32, sha1="2" * 40, sha256="3" * 64,
                            download_token="legacy", is_archived=False)
        db.add(record)
        db.commit()
        file_id = record.id
    Base.metadata.create_all(database)
    Base.metadata.create_all(database)
    with Session(database) as db:
        assert db.get(StoredFile, file_id).original_filename == "legacy.txt"
        assert db.scalars(select(SandboxAnalysis)).all() == []
    database.dispose()


def test_sandbox_rejects_unapproved_endpoint_and_unencrypted_save(monkeypatch):
    monkeypatch.setattr(settings, "feature_encryption_key", SecretStr(""))
    with TestClient(app) as client:
        create_admin()
        login(client)
        page = client.get("/account/features")
        token = csrf(page)
        response = client.post(SAVE, data={"csrf_token": token, "enabled": "on",
                                          "endpoint": "https://unapproved.example/api", "credential": KEY})
        assert response.status_code == 400 and "Approve this JoeSandbox endpoint" in response.text
        response = save(client, enabled="on", credential=KEY)
        assert response.status_code == 400 and "DROPZONE_FEATURE_ENCRYPTION_KEY" in response.text
        assert KEY not in response.text
        with SessionLocal() as db:
            assert db.get(FeatureSettings, JOE) is None


def test_delegated_settings_and_upload_results():
    with TestClient(app) as client:
        create_admin()
        with SessionLocal() as db:
            role = Role(name="Sandbox delegation fixture", permissions="upload,files,sandbox_view,sandbox_manage")
            db.add(role)
            db.flush()
            db.add(User(username="sandbox-delegated-settings", role_id=role.id,
                        password_hash=hash_password("correct-horse-battery-staple")))
            db.commit()
        login(client, "sandbox-delegated-settings")
        page = client.get("/account/features")
        assert page.status_code == 200 and "JoeSandbox Integration" in page.text
        assert "VirusTotal File Acquisition" not in page.text
        assert client.post("/account/features/virustotal", data={"csrf_token": csrf(page)}).status_code == 403
        assert save(client, enabled="on", credential=KEY).status_code == 200
        assert "No sandbox analysis records found." in client.get("/sandbox").text
        page = client.get("/")
        upload = client.post("/upload", data={"csrf_token": csrf(page)},
                             files={"sample": ("file-details-fixture.txt", b"harmless")})
        assert upload.status_code == 200 and "Sandbox Analysis" in upload.text
        assert 'data-copy-target="download-url"' in upload.text
        client.cookies.clear()
        page = client.get("/")
        upload = client.post("/upload", data={"csrf_token": csrf(page)},
                             files={"sample": ("anonymous-sandbox-fixture.txt", b"harmless")})
        assert upload.status_code == 200
        assert "Anonymous sandbox analysis requests are disabled." in upload.text
        assert "Submit to JoeSandbox" not in upload.text


def test_both_features_share_encryption_and_legacy_joe_format(monkeypatch, tmp_path):
    from Cryptodome.Cipher import AES

    from app.config import Settings
    from app.features import SEALED_PREFIX

    monkeypatch.delenv("DROPZONE_FEATURE_ENCRYPTION_KEY", raising=False)
    key = b"x" * 32
    encoded = base64.urlsafe_b64encode(key).decode().rstrip("=")
    dotenv = tmp_path / ".env"
    dotenv.write_text(f"DROPZONE_FEATURE_ENCRYPTION_KEY={encoded}\n")
    monkeypatch.setattr(settings, "feature_encryption_key", Settings(_env_file=dotenv).feature_encryption_key)
    with TestClient(app) as client:
        create_admin()
        login(client)
        assert save(client, enabled="on", credential=KEY).status_code == 200
        page = client.get("/account/features")
        vt_key = "harmless-virustotal-credential"
        response = client.post("/account/features/virustotal", data={
            "csrf_token": csrf(page), "enabled": "on", "credential": vt_key,
        })
        assert response.status_code == 200
        assert vt_key not in response.text and encoded not in response.text
        with SessionLocal() as db:
            joe_ref = db.get(FeatureSettings, JOE).credential_ref
            vt_ref = db.get(FeatureSettings, "virustotal").credential_ref
        secret_dir = settings.storage_path / ".feature-secrets"
        assert (secret_dir / vt_ref).read_text().startswith(SEALED_PREFIX)
        cipher = AES.new(key, AES.MODE_GCM)
        cipher.update(f"{JOE}:{joe_ref}".encode())
        encrypted, tag = cipher.encrypt_and_digest(KEY.encode())
        (secret_dir / joe_ref).write_bytes(base64.b64encode(cipher.nonce + tag + encrypted))
    try:
        with TestClient(app) as client:
            login(client)
            with SessionLocal() as db:
                assert feature_state(db, JOE).credential.get_secret_value() == KEY
                assert feature_state(db, "virustotal").credential.get_secret_value() == vt_key
            monkeypatch.setattr(settings, "feature_encryption_key", SecretStr(
                base64.urlsafe_b64encode(b"z" * 32).decode(),
            ))
            page = client.get("/account/features")
            assert "could not be decrypted" in page.text
            assert KEY not in page.text and vt_key not in page.text
            response = client.post(f"{SAVE}/test", data={"csrf_token": csrf(page)})
            assert response.json()["code"] == "credential_decrypt_failed"
    finally:
        with SessionLocal() as db:
            row = db.get(FeatureSettings, "virustotal")
            if row:
                db.delete(row)
                db.commit()


def test_local_analysis_request_lifecycle_and_duplicate_replay():
    with TestClient(app) as client:
        create_admin()
        login(client)
        seed_catalog()
        assert save(client, enabled="on", credential=KEY, default_platform="fixture-system").status_code == 200
        upload = client.post("/upload", data={"csrf_token": csrf(client.get("/"))},
                             files={"sample": ("sandbox-request-fixture.txt", b"harmless")})
        assert 'data-open-sandbox-request' in upload.text
        with SessionLocal() as db:
            file = db.scalar(select(StoredFile).where(StoredFile.original_filename == "sandbox-request-fixture.txt"))
            file_id = file.id
        assert 'data-open-sandbox-request' in client.get("/admin").text
        assert 'data-open-sandbox-request' in client.get(f"/admin/files/{file_id}").text
        writer = issue_token(client, "sandbox:request", "sandbox:read", "files:read")
        catalog = client.get("/api/v1/sandbox/providers/joesandbox/environments", headers=writer).json()
        assert catalog["default_environment"] == "fixture-system"
        assert catalog["catalog_state"] == "fresh"
        data = {"file_id": file_id, "provider": JOE, "environment_id": "fixture-system",
                "external_case_id": "case-fixture", "authorized": True}
        url = "/api/v1/sandbox/analyses"
        headers = {**writer, "Idempotency-Key": "harmless-api-request-0001"}
        assert client.post(url, headers=headers, json={**data, "authorized": False}).status_code == 403
        assert client.post(url, headers=headers, json={**data, "environment_id": "unknown"}).status_code == 422
        assert client.post(url, headers={"Idempotency-Key": "anonymous-request-0001"}, json=data).status_code == 401
        accepted = client.post(url, headers=headers, json=data)
        assert accepted.status_code == 201
        record = accepted.json()
        assert record["status"] == "requested" and record["completed_at"] is None
        assert client.post(url, headers=headers, json=data).json()["id"] == record["id"]
        assert client.post(url, headers=headers, json={**data, "external_case_id": "different"}).status_code == 409
        web_data = {**data, "authorized": "on", "idempotency_key": "harmless-web-request-0001",
                    "csrf_token": csrf(upload)}
        web_result = client.post("/sandbox/requests", data=web_data)
        assert web_result.status_code == 201
        assert client.post("/sandbox/requests", data=web_data).json()["id"] == web_result.json()["id"]
    with TestClient(app) as client:
        login(client)
        with SessionLocal() as db:
            analysis = db.get(SandboxAnalysis, record["id"])
            assert analysis.status == "requested"
            for status in ("queued", "running", "finished"):
                update_provider_status(analysis, status, db=db)
            db.commit()
        result = client.get(f"{url}/{record['id']}", headers=writer).json()
        assert result["status"] == "completed" and result["completed_at"]
        assert client.get(f"/api/v1/files/{file_id}/analyses", headers=writer).json()["total"] == 2
        assert "sandbox-request-fixture.txt" in client.get("/sandbox?status=completed").text
        oldest = client.get("/sandbox?q=sandbox-request-fixture.txt&oldest_first=true").text
        newest = client.get("/sandbox?q=sandbox-request-fixture.txt").text
        first_row = f'id="analysis-{record["id"]}"'
        second_row = f'id="analysis-{web_result.json()["id"]}"'
        assert oldest.index(first_row) < oldest.index(second_row)
        assert newest.index(second_row) < newest.index(first_row)


def test_catalog_rejects_unprobed_selection_and_preserves_unavailable_default():
    with TestClient(app) as client:
        create_admin()
        login(client)
        assert save(client, enabled="on", credential=KEY, default_platform="unknown").status_code == 400
        seed_catalog()
        assert save(client, enabled="on", credential=KEY, default_platform="fixture-system").status_code == 200
        assert save(client, enabled="on", credential="different-key", default_platform="unknown").status_code == 400
        seed_catalog(())
        page = client.get("/account/features")
        assert "0 available environments" in page.text
        assert "The saved default is unavailable" in page.text
        with SessionLocal() as db:
            assert feature_state(db, JOE).options.default_platform == "fixture-system"


def test_legacy_status_constraint_is_migrated_without_losing_rows(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from sqlalchemy.schema import CreateTable

    from app.database import Base

    database = create_engine(f"sqlite:///{tmp_path / 'phase1.db'}")
    with database.begin() as connection:
        StoredFile.__table__.create(connection)
        legacy = str(CreateTable(SandboxAnalysis.__table__).compile(connection)).replace("'requested', ", "")
        connection.exec_driver_sql(legacy)
        for index in SandboxAnalysis.__table__.indexes:
            index.create(connection)
    with Session(database) as db:
        old = SandboxAnalysis(provider=JOE, platform="historical", status="completed", requested_by="fixture")
        db.add(old)
        db.commit()
        old_id = old.id
    migrate_sandbox_status(database)
    Base.metadata.create_all(database)
    migrate_sandbox_status(database)
    with Session(database) as db:
        db.add(SandboxAnalysis(provider=JOE, platform="fixture", status="requested", requested_by="fixture"))
        db.commit()
        assert db.get(SandboxAnalysis, old_id).status == "completed"
    database.dispose()


def test_saved_catalog_stales_and_discovery_failure_does_not_erase_settings(monkeypatch):
    from datetime import timedelta
    from app.models import utcnow
    from app.sandbox_provider import ProviderError

    with TestClient(app) as client:
        create_admin()
        login(client)
        seed_catalog()
        assert save(client, enabled="on", credential=KEY, default_platform="fixture-system").status_code == 200
        headers = issue_token(client, "sandbox:read")
        with SessionLocal() as db:
            catalog = db.scalar(select(SandboxEnvironmentCatalog))
            catalog.discovered_at = utcnow() - timedelta(days=2)
            db.commit()
        original_catalog = client.get("/api/v1/sandbox/providers", headers=headers).json()["items"][0]
        assert original_catalog["catalog_state"] == "stale"

        async def unavailable(options, credential):
            raise ProviderError("provider_response", "Provider discovery unavailable.")

        monkeypatch.setattr(PROVIDERS[JOE], "discover", unavailable)
        page = client.get("/account/features")
        response = client.post(f"{SAVE}/test", data={"csrf_token": csrf(page)})
        assert response.json()["environments"] is None
        retained = client.get("/api/v1/sandbox/providers", headers=headers).json()["items"][0]
        assert retained["catalog_state"] == "stale"
        assert retained["platforms"] == ["fixture-system"]
        assert retained["discovered_at"] == original_catalog["discovered_at"]
        readiness = retained["readiness"]
        assert readiness["last_verified_connection_at"] == original_catalog["discovered_at"]
        assert readiness["code"] == "discovery_failed"
        assert readiness["local_requests_available"] is False
        assert readiness["submission_provider_registered"] is False
        assert readiness["submission_provider_approved"] is False
        assert readiness["anonymous_requests_available"] is False
        with SessionLocal() as db:
            state = feature_state(db, JOE)
            assert state.options.default_platform == "fixture-system" and state.credential.get_secret_value() == KEY


def test_v2_system_envelope_normalizes_provider_names_and_logs_only_structure(monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger="uvicorn.error.dropzone.joesandbox")
    original = httpx.AsyncClient
    requests = []

    async def send(request):
        requests.append(request)
        assert parse_qs(request.content.decode()) == {"apikey": [KEY]}
        assert request.headers["content-type"] == "application/x-www-form-urlencoded"
        if request.url.path.endswith("/info"):
            return httpx.Response(200, json={"data": {"account": "private-account-fixture"}})
        return httpx.Response(200, json={"data": [
            {"name": "fixture-System_01", "description": "Fixture display name", "os": None},
            {"name": "fixture-System_01", "description": "Duplicate fixture"},
            {"id": "fixture-System_02", "name": "Fixture second display name", "architecture": {"unknown": True}},
            "fixture-system-03",
            {"display_name": "display-is-not-an-id"},
            KEY,
        ], KEY: "unexpected private field"})

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: original(transport=httpx.MockTransport(send), **kwargs))
    result = asyncio.run(JoeSandbox().discover(JoeOptions(), SecretStr(KEY)))
    assert [str(req.url) for req in requests] == [
        f"{JOE_CLOUD}/v2/server/info", f"{JOE_CLOUD}/v2/server/systems",
    ]
    assert all(req.method == "POST" for req in requests)
    assert [(item.id, item.name) for item in result.environments] == [
        ("fixture-System_01", "Fixture display name"),
        ("fixture-System_02", "Fixture second display name"),
        ("fixture-system-03", "fixture-system-03"),
    ]
    assert result.environments[0].os is None
    assert result.environments[1].architecture is None
    assert "returned=6 normalized=3 rejected=3" in caplog.text
    assert "duplicate_identifier" in caplog.text and "credential_echo" in caplog.text
    assert "http_status=200 content_type=application/json structure=dict fields=['data']" in caplog.text
    assert KEY not in caplog.text and "private-account-fixture" not in caplog.text


@pytest.mark.parametrize(("response", "expected"), [
    ({"json": {"data": []}}, None),
    ({"json": {"data": 42}}, "unsupported_structure"),
    ({"json": {"data": {"status": "ok"}}}, "unsupported_structure"),
    ({"json": {"data": [{"description": "No identifier"}]}}, "normalization_failed"),
    ({"json": {"results": []}}, "invalid_envelope"),
    ({"content": b"<html>private fixture</html>"}, "invalid_json"),
    ({"status_code": 502, "content": b"<html>private fixture</html>"}, "unexpected_http"),
    ({"status_code": 429}, "rate_limited"),
    ({"status_code": 400, "json": {"errors": [{"code": 4, "message": "private fixture"}]}}, "invalid_credentials"),
    ({"status_code": 400, "json": {"errors": [{"code": 2, "message": "private fixture"}]}}, "provider_api_error"),
    ({"status_code": 200, "json": {"data": [], "errors": [{"code": 3}]}}, "provider_api_error"),
    ("timeout", "timeout"),
    ("tls", "tls_validation"),
    ("connectivity", "connectivity"),
])
def test_discovery_classifies_provider_and_transport_failures(monkeypatch, caplog, response, expected):
    original = httpx.AsyncClient

    async def send(request):
        if request.url.path.endswith("/info"):
            return httpx.Response(200, json={"data": {}})
        if response == "timeout":
            raise httpx.ReadTimeout("private fixture", request=request)
        if response == "tls":
            raise httpx.ConnectError("private fixture", request=request) from ssl.SSLCertVerificationError("private fixture")
        if response == "connectivity":
            raise httpx.ConnectError("private fixture", request=request)
        return httpx.Response(**({"status_code": 200} | response))

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: original(transport=httpx.MockTransport(send), **kwargs))
    probe = JoeSandbox().discover(JoeOptions(), SecretStr(KEY))
    if expected is None:
        assert asyncio.run(probe).environments == ()
    else:
        with pytest.raises(ProviderError) as error:
            asyncio.run(probe)
        assert error.value.code == expected
        assert f"error={expected}" in caplog.text
        assert "private fixture" not in str(error.value)
        assert "private fixture" not in caplog.text and KEY not in caplog.text


def private_upload(client, filename):
    import re

    page = client.get("/")
    response = client.post("/upload", data={"csrf_token": csrf(page)}, files={"sample": (filename, b"harmless")})
    assert response.status_code == 200
    assert 'data-copy-target="file-details-url"' in response.text
    assert 'data-copy-target="download-url"' in response.text
    link = re.search(r'id="file-details-url"[^>]+href="([^"]+)"', response.text)
    assert link
    return response, link[1]


def redeem_private(client, link):
    from urllib.parse import urlsplit

    url = urlsplit(link)
    landing = client.get(url.path)
    assert landing.status_code == 200
    assert url.fragment not in landing.text
    return client.post("/file-details/redeem", data={"csrf_token": csrf(landing), "token": url.fragment})


def test_anonymous_private_details_and_local_request_survive_session_loss():
    with TestClient(app) as client:
        create_admin()
        login(client)
        seed_catalog()
        assert save(client, enabled="on", credential=KEY, default_platform="fixture-system").status_code == 200
        client.cookies.clear()
        disabled, old_link = private_upload(client, "sandbox-default-off-fixture.txt")
        assert "Submit to JoeSandbox" not in disabled.text
        client.cookies.clear()
        login(client)
        save(client, enabled="on", default_platform="fixture-system", allow_anonymous_analysis="on")
        dashboard = client.get("/admin")
        assert 'class="sandbox-action-cell"' in dashboard.text
        assert 'class="button-secondary sandbox-action"' in dashboard.text
        css = client.get("/static/css/mare.css").text
        assert "white-space: nowrap" in css[css.index(".file-table .sandbox-action {"):]
        client.cookies.clear()
        live, link = private_upload(client, "sandbox-private-fixture.txt")
        assert "Submit to JoeSandbox" in live.text
        assert live.text.count("data-sandbox-dialog") == 1
        assert "fixture-system" in live.text
        client.cookies.clear()
        redeemed = redeem_private(client, link)
        assert redeemed.status_code == 200
        path = redeemed.json()["path"]
        details = client.get(path)
        assert details.status_code == 200
        assert details.headers["Cache-Control"] == "no-store"
        assert details.headers["Referrer-Policy"] == "no-referrer"
        assert details.headers["X-Robots-Tag"] == "noindex, nofollow"
        assert "sandbox-private-fixture.txt" in details.text
        assert "Submit to JoeSandbox" in details.text
        assert "separate JoeSandbox login" in details.text
        assert client.get("/sandbox").status_code == 401
        file_id = path.rsplit("/", 1)[-1]
        other_id = old_link.split("#", 1)[-1].split(".", 1)[0]
        assert client.get(f"/file-details/{other_id}").status_code == 404
        data = {"csrf_token": csrf(details), "file_id": file_id, "provider": JOE,
                "environment_id": "fixture-system", "authorized": "on",
                "idempotency_key": "anonymous-private-request-01"}
        denied = client.post("/sandbox/requests", data={**data, "file_id": other_id})
        assert denied.status_code == 401
        first = client.post("/sandbox/requests", data=data)
        assert first.status_code == 201 and first.json()["status"] == "requested"
        assert client.post("/sandbox/requests", data=data).json()["id"] == first.json()["id"]
        assert client.post("/sandbox/requests", data={**data, "idempotency_key": "anonymous-private-request-02"}).status_code == 409
        with SessionLocal() as db:
            analysis = db.get(SandboxAnalysis, first.json()["id"])
            update_provider_status(analysis, "finished", db=db)
            analysis.report_reference = "4523456"
            db.add(SandboxAnalysis(file_id=file_id, provider=JOE, platform="hidden-user-system",
                                   status="completed", requested_by="another-user", report_reference="432100"))
            db.commit()
        client.cookies.clear()
        login(client)
        save(client, enabled="on", default_platform="fixture-system")
        client.cookies.clear()
        assert redeem_private(client, link).status_code == 200
        details = client.get(path)
        assert "4523456" in details.text
        assert "432100" not in details.text and "hidden-user-system" not in details.text
        assert "Submit to JoeSandbox" not in details.text
        replay_data = {**data, "csrf_token": csrf(client.get("/"))}
        assert client.post("/sandbox/requests", data=replay_data).json()["id"] == first.json()["id"]
        assert client.post(
            "/sandbox/requests", data={**replay_data, "idempotency_key": "anonymous-request-after-disabled"},
        ).status_code == 403
    with TestClient(app) as client:
        assert redeem_private(client, link).status_code == 200
        assert "4523456" in client.get(path).text


def test_private_links_can_be_revoked_and_file_deletion_removes_share():
    from urllib.parse import urlsplit

    with TestClient(app) as client:
        _, revoked_link = private_upload(client, "revoked-private-fixture.txt")
        _, deleted_link = private_upload(client, "deleted-private-fixture.txt")
        revoked_id = urlsplit(revoked_link).fragment.split(".", 1)[0]
        deleted_id = urlsplit(deleted_link).fragment.split(".", 1)[0]
        assert redeem_private(client, revoked_link[:-1]).status_code == 404
        create_admin()
        login(client)
        page = client.get(f"/admin/files/{revoked_id}")
        assert client.post(f"/admin/files/{revoked_id}/private-link/revoke",
                           data={"csrf_token": csrf(page)}, follow_redirects=False).status_code == 303
        page = client.get(f"/admin/files/{deleted_id}")
        assert client.post(f"/admin/files/{deleted_id}/delete",
                           data={"csrf_token": csrf(page)}, follow_redirects=False).status_code == 303
        client.cookies.clear()
        assert redeem_private(client, revoked_link).status_code == 404
        assert redeem_private(client, deleted_link).status_code == 404
        assert client.get(f"/file-details/{revoked_id}").status_code == 404


def test_anonymous_request_rate_limit_and_unavailable_provider():
    from app.models import AuditEvent

    with TestClient(app) as client:
        create_admin()
        login(client)
        assert save(client, enabled="on", credential=KEY, allow_anonymous_analysis="on").status_code == 200
        client.cookies.clear()
        upload, link = private_upload(client, "sandbox-limited-fixture.txt")
        assert "JoeSandbox analysis is currently unavailable." in upload.text
        assert "Submit to JoeSandbox" not in upload.text
        seed_catalog()
        path = redeem_private(client, link).json()["path"]
        details = client.get(path)
        assert "Submit to JoeSandbox" in details.text
        with SessionLocal() as db:
            db.add_all([AuditEvent(event_type="SANDBOX_ANONYMOUS_REQUESTED", source_ip="testclient") for _ in range(3)])
            db.commit()
        result = client.post("/sandbox/requests", data={
            "csrf_token": csrf(details), "provider": JOE, "file_id": path.rsplit("/", 1)[-1],
            "environment_id": "fixture-system", "authorized": "on", "idempotency_key": "anonymous-quota-fixture",
        })
        assert result.status_code == 429


def test_file_views_share_readiness_and_submit_label():
    with TestClient(app) as client:
        create_admin()
        login(client)
        assert save(client, enabled="on").status_code == 200
        missing, _ = private_upload(client, "joe-not-configured-fixture.txt")
        assert "no usable API credential" in missing.text
        assert "Submit to JoeSandbox" not in missing.text

        assert save(client, enabled="on", credential=KEY).status_code == 200
        stale, stale_link = private_upload(client, "joe-no-catalog-fixture.txt")
        assert "refresh its environment catalog" in stale.text
        assert "Submit to JoeSandbox" not in stale.text
        assert "New Analysis" not in client.get("/admin").text
        private = redeem_private(client, stale_link).json()["path"]
        assert "refresh its environment catalog" in client.get(private).text

        seed_catalog()
        assert save(client, enabled="on", default_platform="fixture-system").status_code == 200
        ready, link = private_upload(client, "joe-authenticated-fixture.txt")
        assert "Submit to JoeSandbox" in ready.text
        assert "Live JoeSandbox submission is unavailable" in ready.text
        assert "fixture-system" in ready.text
        assert ready.text.count("data-sandbox-dialog") == 1
        assert "New Analysis" in client.get("/admin").text
        details = client.get(redeem_private(client, link).json()["path"])
        assert "Submit to JoeSandbox" in details.text and details.text.count("data-sandbox-dialog") == 1

        seed_catalog((Environment(id="alternate-system", name="Alternate system"),))
        private = redeem_private(client, link).json()["path"]
        details = client.get(private)
        assert "Choose an available environment" in details.text and "alternate-system" in details.text
        assert "Submit to JoeSandbox" in details.text

        save(client)
        assert "New Analysis" not in client.get("/admin").text
        assert "Submit to JoeSandbox" not in client.get(private).text


def test_virustotal_completion_can_open_same_joe_dialog(monkeypatch):
    from test_acquisition import CREDENTIAL, SHA256, WEB_ACQUIRE, mock_provider, poll

    monkeypatch.setattr(settings, "virustotal_enabled", True)
    monkeypatch.setattr(settings, "virustotal_api_key", SecretStr(CREDENTIAL))
    mock_provider(monkeypatch)
    with TestClient(app) as client:
        create_admin()
        login(client)
        seed_catalog()
        assert save(client, enabled="on", credential=KEY, default_platform="fixture-system").status_code == 200
        page = client.get("/?mode=virustotal")
        response = client.post(WEB_ACQUIRE, data={"file_hash": SHA256, "csrf_token": csrf(page)}, follow_redirects=False)
        assert response.status_code == 303
        completed = poll(client, response.headers["location"])
        assert "Submit to JoeSandbox" in completed.text
        assert completed.text.count("data-sandbox-dialog") == 1
        assert 'data-copy-target="download-url"' in completed.text
        assert 'data-copy-target="file-details-url"' in completed.text


def test_confirmation_survives_restart_and_mock_status_refresh_is_controlled(monkeypatch):
    from datetime import timedelta

    from app import sandbox_refresh
    from app.models import utcnow
    from app.sandbox_provider import APPROVED_STATUS_READERS, AnalysisObservation

    now = utcnow()
    monkeypatch.setattr(sandbox_refresh, "utcnow", lambda: now)

    class MockReader:
        report_references = True

        def __init__(self):
            self.outcomes = iter([
                AnalysisObservation("running"),
                ConnectionError("private transport message"),
                ProviderError("rate_limited", "private provider message"),
                AnalysisObservation("finished", "99123"),
            ])
            self.calls = 0

        async def read_status(self, options, credential, provider_analysis_id):
            assert provider_analysis_id == "fixture-authoritative-id"
            self.calls += 1
            outcome = next(self.outcomes)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

    reader = MockReader()
    with TestClient(app) as client:
        create_admin()
        login(client)
        seed_catalog()
        save(client, enabled="on", credential=KEY)
        _, link = private_upload(client, "phase-three-confirmation-fixture.txt")
        file_id = link.split("#", 1)[1].split(".", 1)[0]
        token = issue_token(client, "files:read", "sandbox:read", "sandbox:request", "sandbox:reports")
        no_reports = issue_token(client, "files:read", "sandbox:read")
        headers = {**token, "Idempotency-Key": "phase-three-stable-request"}
        data = {"file_id": file_id, "provider": JOE, "environment_id": "fixture-system", "authorized": True}
        provider = client.get("/api/v1/sandbox/providers", headers=token).json()["items"][0]
        readiness = provider["readiness"]
        assert readiness["local_requests_available"] and readiness["authentication_verified"]
        assert not readiness["submission_provider_registered"]
        assert not readiness["status_retrieval_available"]
        first = client.post("/api/v1/sandbox/analyses", headers=headers, json=data)
        assert first.status_code == 201
        confirmation = first.json()
        assert confirmation["confirmation"] == "accepted_local" and confirmation["external_submission"] is False
        assert confirmation["report_state"] == "pending"
        assert first.headers["Location"] == confirmation["location"]
        assert client.post(f"{confirmation['location']}/refresh", headers=token).status_code == 409

    with TestClient(app) as client:
        replay = client.post("/api/v1/sandbox/analyses", headers=headers, json=data).json()
        assert replay["id"] == confirmation["id"]
        with SessionLocal() as db:
            record = db.get(SandboxAnalysis, replay["id"])
            record.provider_analysis_id = "fixture-authoritative-id"
            db.commit()
        refresh_url = f"{confirmation['location']}/refresh"
        assert client.post(refresh_url, headers=token).json()["detail"]["code"] == "status_reader_unavailable"
        monkeypatch.setitem(APPROVED_STATUS_READERS, JOE, reader)
        assert client.post(refresh_url, headers=token).json()["status"] == "running"
        assert client.post(refresh_url, headers=token).status_code == 429
        assert reader.calls == 1
        now += timedelta(seconds=31)
        disconnected = client.post(refresh_url, headers=token)
        assert disconnected.status_code == 503 and "private transport message" not in disconnected.text
        assert client.get(confirmation["location"], headers=token).json()["status"] == "running"
        now += timedelta(seconds=31)
        throttled = client.post(refresh_url, headers=token)
        assert throttled.status_code == 429 and throttled.headers["Retry-After"] == "60"
        assert "private provider message" not in throttled.text
        assert client.get(confirmation["location"], headers=token).json()["status"] == "running"
        now += timedelta(seconds=61)
        completed = client.post(refresh_url, headers=token).json()
        assert completed["status"] == "completed"
        assert completed["report_state"] == "available" and completed["report_reference"] == "99123"
        assert completed["completed_at"] is not None
        restricted = client.get(confirmation["location"], headers=no_reports).json()
        assert restricted["report_state"] == "restricted" and restricted["report_reference"] is None
        assert reader.calls == 4


def wait_for_processing(client, location, headers, state):
    import time

    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        record = client.get(location, headers=headers).json()
        if record["processing_state"] == state:
            return record
        time.sleep(0.05)
    pytest.fail(f"Analysis did not reach processing state {state}: {record['processing_state']}")


@pytest.mark.parametrize("anonymous", [False, True])
def test_mock_provider_end_to_end(monkeypatch, anonymous):
    from datetime import timedelta

    from app import sandbox_processing, sandbox_provider, sandbox_refresh
    from app.models import utcnow
    from app.sandbox_provider import (
        APPROVED_PROCESSORS, APPROVED_STATUS_READERS, AnalysisObservation, JoeSandboxProcessor, ProcessingResult,
    )

    calls = []
    now = utcnow()
    webid = "576123"

    class ReviewedFixtureOperation:
        provider_id = JOE

        def approved_for(self, context):
            return context == catalog_context(JOE, JOE_CLOUD, SecretStr(KEY))

        async def submit(self, options, credential, request):
            assert options.default_platform == "fixture-system" and options.endpoint == JOE_CLOUD
            assert credential.get_secret_value() == KEY
            calls.append(vars(request))
            return ProcessingResult(webid, "queued")

    class Reader:
        report_references = True

        async def read_status(self, options, credential, provider_analysis_id):
            assert provider_analysis_id == webid
            return AnalysisObservation("finished", webid if available else None, available)

    available = True
    monkeypatch.setitem(APPROVED_STATUS_READERS, JOE, Reader())
    monkeypatch.setattr(sandbox_refresh, "utcnow", lambda: now)
    with TestClient(app) as client:
        create_admin()
        login(client)
        seed_catalog()
        save(client, enabled="on", credential=KEY, default_platform="fixture-system", allow_anonymous_analysis="on")

    worker = sandbox_processing._worker

    async def check_registration_before_worker(stop):
        assert type(APPROVED_PROCESSORS.get(JOE)) is JoeSandboxProcessor
        initial = APPROVED_PROCESSORS[JOE]
        async with sandbox_processing.registered_sandbox_processors():
            assert APPROVED_PROCESSORS[JOE] is initial
        await worker(stop)

    monkeypatch.setattr(sandbox_provider, "REVIEWED_JOE_SUBMISSION", ReviewedFixtureOperation())
    monkeypatch.setattr(sandbox_processing, "_worker", check_registration_before_worker)
    with TestClient(app) as client:
        login(client)
        headers = issue_token(client, "files:read", "sandbox:read", "sandbox:reports")
        readiness = client.get("/api/v1/sandbox/providers", headers=headers).json()["items"][0]["readiness"]
        assert readiness["code"] == "approved_provider_operational"
        if anonymous:
            client.cookies.clear()
        upload, private_link = private_upload(client, "approved-harmless-fixture.txt")
        assert "data-sandbox-dialog" in upload.text and "fixture-system" in upload.text
        file_id = private_link.split("#", 1)[1].split(".", 1)[0]
        form = {"csrf_token": csrf(upload), "file_id": file_id, "provider": JOE,
                "environment_id": "fixture-system", "authorized": "on",
                "idempotency_key": "phase3c-fixture-replay"}
        receipt = client.post("/sandbox/requests", data=form)
        assert receipt.status_code == 201
        analysis_id = receipt.json()["request_id"]
        location = f"/api/v1/sandbox/analyses/{analysis_id}"
        linked = wait_for_processing(client, location, headers, "linked")
        assert linked["provider_analysis_id"] == webid and linked["status"] == "queued"
        replay = client.post("/sandbox/requests", data=form).json()
        assert replay["id"] == analysis_id and replay["external_submission"] is True
        assert calls == [{"request_id": analysis_id, "file_id": file_id, "environment_id": "fixture-system"}]
        refresh = client.post(f"{location}/refresh", headers=headers)
        assert refresh.status_code == 200, refresh.text
        assert refresh.json()["report_reference"] == webid

    assert JOE not in APPROVED_PROCESSORS
    with TestClient(app) as client:
        if anonymous:
            details = client.get(redeem_private(client, private_link).json()["path"])
        else:
            login(client)
            details = client.get(f"/admin/files/{file_id}")
            assert webid in client.get("/sandbox").text
        assert analysis_id in details.text and webid in details.text and "Completed" in details.text
        record = client.get(location, headers=headers).json()
        assert record["last_synced_at"] and record["provider_status"] == "finished"
        available = False
        now += timedelta(seconds=31)
        expired = client.post(f"{location}/refresh", headers=headers).json()
        assert expired["report_state"] == "unavailable" and expired["report_reference"] is None


def test_timed_out_and_interrupted_processing_do_not_redispatch(monkeypatch):
    from datetime import timedelta

    from app import sandbox_processing
    from app.models import SandboxProcessingJob, utcnow
    from app.sandbox_provider import APPROVED_PROCESSORS

    class Processor:
        calls = 0

        def approved_for(self, context):
            return True

        async def process(self, request):
            self.calls += 1
            raise TimeoutError("private provider detail")

    processor = Processor()
    monkeypatch.setitem(APPROVED_PROCESSORS, JOE, processor)
    with TestClient(app) as client:
        create_admin()
        login(client)
        seed_catalog()
        save(client, enabled="on", credential=KEY)
        _, link = private_upload(client, "timeout-harmless-fixture.txt")
        file_id = link.split("#", 1)[1].split(".", 1)[0]
        headers = {**issue_token(client, "files:read", "sandbox:read", "sandbox:request"),
                   "Idempotency-Key": "phase3c-timeout-replay"}
        url = "/api/v1/sandbox/analyses"
        body = {"file_id": file_id, "provider": JOE, "environment_id": "fixture-system", "authorized": True}
        location = client.post(url, headers=headers, json=body).headers["Location"]
        record = wait_for_processing(client, location, headers, "uncertain")
        assert record["status"] == "requested" and record["processing_error"] == "dispatch_outcome_unknown"
        assert processor.calls == 1
        # Simulate durable state left after dispatch by a terminated application.
        monkeypatch.setattr(sandbox_processing, "utcnow", lambda: utcnow() - timedelta(minutes=1))
        with SessionLocal() as db:
            job = db.get(SandboxProcessingJob, record["id"])
            job.state = "processing"
            job.available_at = utcnow() - timedelta(seconds=1)
            db.commit()

    monkeypatch.setattr(sandbox_processing, "utcnow", utcnow)
    with TestClient(app) as client:
        record = wait_for_processing(client, location, headers, "uncertain")
        assert record["processing_error"] == "dispatch_interrupted"
        replay = client.post(url, headers=headers, json=body).json()
        assert replay["id"] == record["id"] and replay["external_submission"] is False
        new_headers = {**headers, "Idempotency-Key": "phase3c-attempt-new-key"}
        second_location = client.post(url, headers=new_headers, json=body).headers["Location"]
        blocked = wait_for_processing(client, second_location, headers, "failed")
        assert blocked["processing_error"] == "prior_dispatch_unconfirmed"
        assert processor.calls == 1


def test_joe_read_only_lookup_uses_official_webid_form(monkeypatch):
    from app.sandbox_provider import JoeStatusReader

    def reply(request):
        assert request.method == "POST" and str(request.url) == f"{JOE_CLOUD}/v2/analysis/info"
        assert parse_qs(request.content.decode()) == {"apikey": [KEY], "webid": ["42001"]}
        return httpx.Response(200, json={"data": {"status": "finished", "irrelevant": KEY}})

    actual_client = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: actual_client(
        transport=httpx.MockTransport(reply), **kwargs,
    ))
    observed = asyncio.run(JoeStatusReader().read_status(JoeOptions(), SecretStr(KEY), "42001"))
    assert observed.status == "finished"
    assert observed.report_reference is None and observed.report_available is None


def test_concurrent_replays_and_bounded_predispatch_retry(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from datetime import timedelta

    from app import sandbox_processing
    from app.models import utcnow
    from app.sandbox_provider import APPROVED_PROCESSORS, NotDispatched

    now = utcnow()

    class RateLimitedProcessor:
        calls = []

        def approved_for(self, context):
            return True

        async def process(self, request):
            self.calls.append(request.request_id)
            raise NotDispatched(retry_after=72)

    async def manually_driven_worker(stop):
        await stop.wait()

    processor = RateLimitedProcessor()
    monkeypatch.setattr(sandbox_processing, "_worker", manually_driven_worker)
    monkeypatch.setitem(APPROVED_PROCESSORS, JOE, processor)
    monkeypatch.setattr(sandbox_processing, "utcnow", lambda: now)
    with TestClient(app) as client:
        create_admin()
        login(client)
        seed_catalog()
        save(client, enabled="on", credential=KEY)
        _, link = private_upload(client, "rate-limit-harmless-fixture.txt")
        file_id = link.split("#", 1)[1].split(".", 1)[0]
        headers = {**issue_token(client, "files:read", "sandbox:read", "sandbox:request"),
                   "Idempotency-Key": "phase3c-concurrent-replay"}
        url = "/api/v1/sandbox/analyses"
        body = {"file_id": file_id, "provider": JOE, "environment_id": "fixture-system", "authorized": True}
        with ThreadPoolExecutor(max_workers=2) as pool:
            requests = [pool.submit(client.post, url, headers=headers, json=body) for _ in range(2)]
            responses = [future.result() for future in requests]
        assert [response.status_code for response in responses] == [201, 201]
        assert responses[0].json()["id"] == responses[1].json()["id"]
        location = responses[0].headers["Location"]

        # Drive due work on the application's event loop without sleeping for real rate-limit windows.
        assert client.portal is not None
        now += timedelta(seconds=2)
        client.portal.call(sandbox_processing.process_next_request)
        assert len(processor.calls) == 1
        now += timedelta(seconds=71)
        assert not client.portal.call(sandbox_processing.process_next_request)
        for advance in (1, 72):
            now += timedelta(seconds=advance)
            client.portal.call(sandbox_processing.process_next_request)
        failed = wait_for_processing(client, location, headers, "failed")
        assert failed["processing_error"] == "provider_rate_limited"
        assert processor.calls == [failed["id"]] * 3
        now += timedelta(minutes=10)
        assert not client.portal.call(sandbox_processing.process_next_request)
        schema = app.openapi()["components"]["schemas"]["AnalysisResponse"]["properties"]
        assert {"request_id", "processing_state", "last_synced_at", "report_state"} <= schema.keys()


@pytest.mark.parametrize(("registration", "message"), [
    ("missing", "Deploy a reviewed JoeSandbox submission operation"),
    ("invalid", "The registration is invalid"),
    ("endpoint_mismatch", "Processor declined the current configuration"),
    ("credential_mismatch", "Processor declined the current configuration"),
    ("approval_error", "Approval check failed"),
])
def test_processor_registration_diagnostics_and_local_fallback(monkeypatch, caplog, registration, message):
    from app.sandbox_provider import APPROVED_PROCESSORS

    class Processor:
        def approved_for(self, context):
            if registration == "approval_error":
                raise RuntimeError(CANDIDATE)
            endpoint = "https://alternate.example/api" if registration == "endpoint_mismatch" else JOE_CLOUD
            credential = CANDIDATE if registration == "credential_mismatch" else KEY
            return context == catalog_context(JOE, endpoint, SecretStr(credential))

        async def process(self, request):
            pytest.fail("An unapproved processor must never receive the request")

    if registration != "missing":
        monkeypatch.setitem(APPROVED_PROCESSORS, JOE, object() if registration == "invalid" else Processor())
    with TestClient(app) as client:
        create_admin()
        login(client)
        seed_catalog()
        page = save(client, enabled="on", credential=KEY, default_platform="fixture-system")
        assert page.status_code == 200
        assert message in page.text
        assert KEY not in page.text and CANDIDATE not in caplog.text

        bearer = issue_token(client, "files:read", "sandbox:read", "sandbox:request")
        readiness = client.get("/api/v1/sandbox/providers", headers=bearer).json()["items"][0]["readiness"]
        assert readiness["authentication_verified"]
        assert readiness["environment_discovery_ready"]
        assert readiness["local_requests_available"]
        assert readiness["submission_provider_registered"] == (registration != "missing")
        assert not readiness["submission_provider_approved"]
        assert not readiness["provider_analysis_available"]
        assert "processor_registration" not in readiness
        assert "processor_context_available" not in readiness

        _, link = private_upload(client, "registration-harmless-fixture.txt")
        file_id = link.split("#", 1)[1].split(".", 1)[0]
        body = {"file_id": file_id, "provider": JOE, "environment_id": "fixture-system", "authorized": True}
        headers = {**bearer, "Idempotency-Key": "phase3e-registration-replay"}
        url = "/api/v1/sandbox/analyses"
        response = client.post(url, headers=headers, json=body)
        assert response.status_code == 201
        receipt = response.json()
        assert receipt["processing_state"] == "local" and not receipt["external_submission"]
        assert client.post(url, headers=headers, json=body).json()["request_id"] == receipt["request_id"]


def test_queued_processor_job_is_not_rebound_after_credential_rotation_and_restart(monkeypatch):
    from app import sandbox_processing
    from app.sandbox_provider import APPROVED_PROCESSORS

    approved_contexts = {catalog_context(JOE, JOE_CLOUD, SecretStr(KEY))}

    class Processor:
        def approved_for(self, context):
            return context in approved_contexts

        async def process(self, request):
            pytest.fail("Rotating a credential must not rebind a queued request")

    async def paused_worker(stop):
        await stop.wait()

    worker = sandbox_processing._worker
    monkeypatch.setattr(sandbox_processing, "_worker", paused_worker)
    monkeypatch.setitem(APPROVED_PROCESSORS, JOE, Processor())
    with TestClient(app) as client:
        create_admin()
        login(client)
        seed_catalog()
        assert "Approved for the current endpoint and credential" in save(
            client, enabled="on", credential=KEY,
        ).text
        _, link = private_upload(client, "rotation-harmless-fixture.txt")
        file_id = link.split("#", 1)[1].split(".", 1)[0]
        bearer = issue_token(client, "files:read", "sandbox:read", "sandbox:request")
        headers = {**bearer, "Idempotency-Key": "phase3e-rotation-replay"}
        body = {"file_id": file_id, "provider": JOE, "environment_id": "fixture-system", "authorized": True}
        url = "/api/v1/sandbox/analyses"
        receipt = client.post(url, headers=headers, json=body).json()
        assert receipt["processing_state"] == "queued"
        rotated_context = catalog_context(JOE, JOE_CLOUD, SecretStr(CANDIDATE))
        with SessionLocal() as db:
            store_catalog(db, rotated_context, JOE, Discovery(True, (Environment(id="fixture-system", name="Fixture"),)))
            db.commit()
        page = save(client, enabled="on", credential=CANDIDATE)
        assert "Processor declined the current configuration" in page.text
        approved_contexts.add(rotated_context)

    monkeypatch.setattr(sandbox_processing, "_worker", worker)
    with TestClient(app) as client:
        result = wait_for_processing(client, receipt["location"], bearer, "failed")
        assert result["processing_error"] == "processing_authorization_unavailable"
        assert result["provider_analysis_id"] is None
        assert client.post(url, headers=headers, json=body).json()["request_id"] == receipt["request_id"]


def test_production_resolver_rejects_fixture_processor(monkeypatch):
    from app.sandbox_provider import APPROVED_PROCESSORS, resolve_processor

    class FixtureProcessor:
        def approved_for(self, context):
            return True

        async def process(self, request):
            pytest.fail("A fixture processor must never dispatch in production")

    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setitem(APPROVED_PROCESSORS, JOE, FixtureProcessor())
    context = catalog_context(JOE, JOE_CLOUD, SecretStr(KEY))
    assert resolve_processor(JOE, context) == (None, "invalid")


def test_joe_linked_status_and_report_headers_are_checked_separately(monkeypatch):
    from datetime import timedelta

    from app import sandbox_refresh
    from app.models import SandboxProcessingJob, utcnow
    from app.sandbox_provider import APPROVED_STATUS_READERS, JoeStatusReader

    now = utcnow()
    monkeypatch.setattr(sandbox_refresh, "utcnow", lambda: now)
    monkeypatch.setitem(APPROVED_STATUS_READERS, JOE, JoeStatusReader(report_references=True))
    calls = []

    class UnreadReport(httpx.AsyncByteStream):
        async def __aiter__(self):
            pytest.fail("The report body must remain unread")
            yield b""

    async def reply(request):
        calls.append(request.url.path)
        form = parse_qs(request.content.decode())
        assert form["apikey"] == [KEY] and form["webid"] == ["42001"]
        if request.url.path.endswith("/info"):
            return httpx.Response(200, json={"data": {"status": "finished"}})
        assert form["type"] == ["html"]
        if len(calls) == 2:
            return httpx.Response(429, headers={"Retry-After": "74"}, stream=UnreadReport())
        if len(calls) == 3:
            return httpx.Response(404, stream=UnreadReport())
        return httpx.Response(200, headers={"Content-Disposition": 'attachment; filename="fixture.html"'},
                              stream=UnreadReport())

    actual_client = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: actual_client(
        transport=httpx.MockTransport(reply), **kwargs,
    ))
    with TestClient(app) as client:
        create_admin()
        login(client)
        seed_catalog()
        save(client, enabled="on", credential=KEY)
        reporter = issue_token(client, "files:read", "sandbox:read", "sandbox:reports")
        status_reader = issue_token(client, "files:read", "sandbox:read")
        with SessionLocal() as db:
            analysis = SandboxAnalysis(provider=JOE, provider_analysis_id="42001", platform="fixture-system",
                                       status="running", requested_by="fixture")
            db.add(analysis)
            db.flush()
            db.add(SandboxProcessingJob(
                analysis_id=analysis.id, state="linked", principal="fixture",
                context=catalog_context(JOE, JOE_CLOUD, SecretStr(KEY)),
            ))
            db.commit()
            url = f"/api/v1/sandbox/analyses/{analysis.id}"

        completed = client.post(f"{url}/refresh", headers=status_reader).json()
        assert completed["status"] == "completed" and completed["report_state"] == "unknown"
        assert completed["last_synced_at"] and not completed["refresh_available"]
        now += timedelta(seconds=31)
        assert client.post(f"{url}/refresh", headers=status_reader).status_code == 409
        limited = client.post(f"{url}/refresh", headers=reporter)
        assert limited.status_code == 429 and limited.headers["Retry-After"] == "74"
        now += timedelta(seconds=31)
        assert client.post(f"{url}/refresh", headers=reporter).status_code == 429
        now += timedelta(seconds=44)
        response = client.post(f"{url}/refresh", headers=reporter)
        assert response.status_code == 503 and response.json()["detail"]["code"] == "report_unverified"
        assert client.get(url, headers=reporter).json()["report_state"] == "unknown"
        now += timedelta(seconds=31)
        report = client.post(f"{url}/refresh", headers=reporter).json()
        assert report["report_reference"] == "42001" and report["report_state"] == "available"
        assert report["last_synced_at"] == completed["last_synced_at"]
        assert not report["refresh_available"]
        assert client.get(url, headers=status_reader).json()["report_reference"] is None
        now += timedelta(seconds=31)
        assert client.post(f"{url}/refresh", headers=reporter).status_code == 409
        assert calls == ["/api/v2/analysis/info", *(["/api/v2/analysis/download"] * 3)]
