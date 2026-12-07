import asyncio
import hashlib
import importlib
import io
import ssl
import sys
import zipfile
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select

from starlette.datastructures import UploadFile

from test_acquisition import csrf, login
from test_smoke import create_admin

from app import joesandbox
from app.config import settings
from app.database import SessionLocal, initialize_schema
from app.features import JOESANDBOX, feature_state
from app.main import app
from app.models import AuditEvent, FeatureSettings, JoeSandboxSubmission, Role, StoredFile, User
from app.rbac import USER_ROLE
from app.security import hash_password
from app.storage import resolve_storage_file, save_upload


API = "https://jbxcloud.joesecurity.org/api"
SECOND_API = "https://joe.example.test/joesandbox/index.php/api"
KEY = "fixture-joe-saved-key"
CANDIDATE = "fixture-joe-unsaved-key"
SETTINGS = "/account/features/joesandbox"


@pytest.fixture
def transport(monkeypatch):
    requests = []
    state = {"data": [{"name": "custom-system", "description": "Custom System"}, "second-system"]}

    def mock(request):
        requests.append(request)
        if state.get("error"):
            raise state["error"]
        return httpx.Response(state.get("status", 200), json={
            key: value for key, value in state.items() if key in {"data", "errors"}
        })

    client = httpx.AsyncClient

    def make_client(**kwargs):
        assert kwargs["follow_redirects"] is False
        assert kwargs.get("verify", True) is True
        return client(transport=httpx.MockTransport(mock), **kwargs)

    monkeypatch.setattr(joesandbox.httpx, "AsyncClient", make_client)
    yield state, requests
    with SessionLocal() as db:
        row = db.get(FeatureSettings, JOESANDBOX)
        if row:
            db.delete(row)
            db.commit()


def save(client, **data):
    return client.post(SETTINGS, data={"csrf_token": csrf(client.get("/account/features")), **data})


def probe(client, **data):
    return client.post(f"{SETTINGS}/test", data={"csrf_token": csrf(client.get("/account/features")), **data})


def test_connection_and_encrypted_persistent_settings(transport, monkeypatch):
    _, requests = transport
    monkeypatch.setattr(settings, "joesandbox_allowed_api_urls", f"{API},{SECOND_API}")
    with TestClient(app) as client:
        create_admin()
        assert client.post(SETTINGS).status_code == 401
        assert client.post(f"{SETTINGS}/test").status_code == 401
        login(client)
        response = save(client, enabled="on", api_url=API, credential=KEY)
        assert response.status_code == 200
        assert KEY not in response.text
        assert "API key configured" in response.text
        assert probe(client, api_url=SECOND_API).json()["code"] == "candidate_key_required"
        assert not requests
        response = probe(client, api_url=SECOND_API, credential=CANDIDATE)
        assert response.json()["code"] == "ok"
        assert CANDIDATE not in response.text
        assert str(requests[0].url) == SECOND_API + "/v2/server/systems"
        assert parse_qs(requests[0].content.decode()) == {"apikey": [CANDIDATE]}
        assert save(client, enabled="on", api_url=API, credential="").status_code == 200
        assert save(client, enabled="on", api_url=SECOND_API, credential="").status_code == 400
        assert probe(client, api_url=API).json()["code"] == "ok"
        assert parse_qs(requests[1].content.decode()) == {"apikey": [KEY]}

    with TestClient(app), SessionLocal() as db:
        row = db.get(FeatureSettings, JOESANDBOX)
        secret_path = settings.storage_path / ".feature-secrets" / row.credential_ref
        assert KEY.encode() not in secret_path.read_bytes()
        assert feature_state(db, JOESANDBOX).credential.get_secret_value() == KEY
        assert feature_state(db, JOESANDBOX).options.api_url == API
        details = [event.detail or "" for event in db.scalars(select(AuditEvent))]
        assert not any(KEY in detail or CANDIDATE in detail for detail in details)


def test_file_dialog_authorization_and_history(transport):
    state, requests = transport
    payload = b"Harmless DropZone fixture."
    with TestClient(app) as client:
        create_admin()
        login(client)
        upload = client.post("/upload", data={"csrf_token": csrf(client.get("/"))}, files={"sample": ("joe.txt", payload)})
        assert upload.status_code in {200, 201}
        with SessionLocal() as db:
            record = db.scalar(select(StoredFile).where(StoredFile.original_filename == "joe.txt"))
            file_id = record.id
            role = db.scalar(select(Role).where(Role.name == USER_ROLE))
            db.add(User(username="joe-reader", password_hash=hash_password("correct-horse-battery-staple"), role_id=role.id))
            db.commit()

        detail = f"/admin/files/{file_id}"
        submit = f"{detail}/joesandbox"
        systems = f"{submit}/systems"
        assert "No JoeSandbox submissions for this file." in client.get(detail).text
        assert "data-joesandbox-open" not in client.get(detail).text
        assert client.get(systems).json()["code"] == "disabled"

        assert save(client, enabled="on", api_url=API, credential=KEY).status_code == 200
        page = client.get(detail)
        assert "<dialog" in page.text
        assert "Submit to JoeSandbox" in page.text
        assert "I am authorized to disclose this file" in page.text
        assert client.get(systems).json() == {"systems": [
            {"id": "custom-system", "name": "Custom System"},
            {"id": "second-system", "name": "second-system"},
        ]}
        form = {"csrf_token": csrf(page), "system_id": "custom-system"}
        assert client.post(submit, data=form).status_code == 422
        form["confirmed"] = "yes"
        assert client.post(submit, data={**form, "system_id": "missing"}).json()["code"] == "invalid_system"
        failure = client.post(submit, data=form)
        assert failure.status_code == 503
        assert failure.json()["code"] == "submission_unavailable"
        assert all(request.url.path == "/api/v2/server/systems" for request in requests)
        assert all(payload not in request.content for request in requests)

        state["error"] = httpx.ReadTimeout("internal provider details")
        failure = client.post(submit, data=form)
        assert failure.status_code == 504
        assert failure.json()["code"] == "timeout"
        assert "internal provider details" not in failure.text
        with SessionLocal() as db:
            assert list(db.scalars(select(JoeSandboxSubmission))) == []
            metadata = dict(
                file_id=file_id, system_id="custom-system", system_name="Custom System",
                username="tester", api_url=API, credential=KEY,
            )
            records = [
                joesandbox.record_confirmed_submission(
                    db, httpx.Response(200, json={"data": {"submission_id": "submission-1001"}}), **metadata,
                    analysis_id=1001, analysis_url="https://jbxcloud.joesecurity.org/analysis/1001/0/html",
                ),
                joesandbox.record_confirmed_submission(
                    db, httpx.Response(200, json={"data": {"submission_id": "submission-1002"}}), **metadata,
                    analysis_id=1002, analysis_url="https://outside.example/analysis/1002",
                ),
                joesandbox.record_confirmed_submission(db, httpx.Response(200, json={"data": {"submission_id": 1003}}), **metadata),
            ]
            assert records[0].analysis_url.endswith("/analysis/1001/0/html")
            assert records[1].analysis_url == ""
            assert records[2].analysis_id == records[2].analysis_url == ""
            assert all(record.state == "confirmed" for record in records)
            db.commit()

        assert save(client, api_url=API).status_code == 200

    with TestClient(app) as client:
        login(client, "joe-reader")
        page = client.get(detail)
        assert "data-joesandbox-open" not in page.text
        assert "submission-1001" in page.text and "submission-1002" in page.text
        assert "<td>1001</td>" in page.text and "<td>1002</td>" in page.text
        assert "<td>1003</td>" in page.text and "<td>Pending</td>" in page.text
        assert KEY not in page.text
        assert 'href="https://jbxcloud.joesecurity.org/analysis/1001/0/html" target="_blank"' in page.text
        assert "outside.example" not in page.text
        assert client.get(systems).status_code == 403
        assert client.post(submit, data=form).status_code == 403
        assert client.post(SETTINGS).status_code == 403
        assert client.get(f"{detail}/download").status_code == 200
        assert client.post(f"{detail}/delete", data={"csrf_token": csrf(page)}, follow_redirects=False).status_code == 303
        with SessionLocal() as db:
            assert list(db.scalars(select(JoeSandboxSubmission))) == []


@pytest.mark.parametrize(("response_data", "expected"), [
    ({"data": []}, "ok"),
    ({"data": {"unknown": True}}, "provider_response"),
    ({"status": 400, "errors": [{"code": 4, "message": "sensitive"}]}, "invalid_credentials"),
    ({"status": 400, "errors": [{"code": 7, "message": "sensitive"}]}, "provider_permissions"),
    ({"status": 429}, "quota_or_rate_limit"),
])
def test_provider_responses_are_sanitized(transport, response_data, expected):
    state, _ = transport
    state.update(response_data)
    with TestClient(app) as client:
        create_admin()
        login(client)
        result = probe(client, api_url=API, credential=KEY)
        assert result.json()["code"] == expected
        assert "sensitive" not in result.text


def test_certificate_failure_is_distinct(transport):
    state, _ = transport
    error = httpx.ConnectError("private TLS details")
    error.__cause__ = ssl.SSLCertVerificationError("private certificate details")
    state["error"] = error
    with TestClient(app) as client:
        create_admin()
        login(client)
        result = probe(client, api_url=API, credential=KEY)
        assert result.json()["code"] == "tls_verification"
        assert "private" not in result.text


@pytest.mark.parametrize("link", [
    "https://jbxcloud.joesecurity.org/analysis/1001?apikey=fixture",
    "https://jbxcloud.joesecurity.org/analysis/1002",
    "https://jbxcloud.joesecurity.org/analysis/%31%30%30%31",
    "https://jbxcloud.joesecurity.org:8443/analysis/1001",
    "http://jbxcloud.joesecurity.org/analysis/1001",
    "https://user@jbxcloud.joesecurity.org/analysis/1001",
])
def test_rejects_untrusted_analysis_links(link):
    assert joesandbox.analysis_link(API, "1001", link) is None


@pytest.mark.parametrize(("response", "expected"), [
    (None, "submission_outcome_uncertain"),
    (httpx.Response(200, content=b"invalid JSON"), "submission_outcome_uncertain"),
    (httpx.Response(200, json={"data": {"webid": 123}}), "submission_outcome_uncertain"),
    (httpx.Response(200, json={"data": {"submission_id": True}}), "submission_outcome_uncertain"),
    (httpx.Response(200, json={"data": {"submission_id": KEY}}), "submission_outcome_uncertain"),
    (httpx.Response(200, json={"data": {"submission_id": 123}, "errors": [{"code": 7}]}), "submission_outcome_uncertain"),
    (httpx.Response(408), "submission_outcome_uncertain"),
    (httpx.Response(504), "submission_outcome_uncertain"),
    (httpx.Response(400, json={"errors": [{"code": 3, "message": KEY}]}), "submission_rejected"),
    (httpx.Response(400, json={"errors": [{"code": 4}]}), "invalid_credentials"),
    (httpx.Response(400, json={"errors": [{"code": 7}]}), "provider_permissions"),
    (httpx.Response(429), "quota_or_rate_limit"),
])
def test_unconfirmed_responses_do_not_stage_records(response, expected):
    with SessionLocal() as db:
        with pytest.raises(joesandbox.JoeSandboxError) as caught:
            joesandbox.record_confirmed_submission(
                db, response, file_id="fixture", system_id="system", system_name="System",
                username="tester", api_url=API, credential=KEY,
            )
        assert not db.new
    assert caught.value.code == expected
    assert KEY not in str(caught.value)


def test_submission_id_migration_preserves_history(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'legacy.db'}")
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TABLE joesandbox_submissions (id VARCHAR(36) PRIMARY KEY, analysis_id VARCHAR(64) NOT NULL)"
        )
        connection.exec_driver_sql("INSERT INTO joesandbox_submissions VALUES ('old', '1001')")
    initialize_schema(engine)
    initialize_schema(engine)
    with engine.connect() as connection:
        columns = inspect(connection).get_columns("joesandbox_submissions")
        assert next(column for column in columns if column["name"] == "submission_id")["nullable"]
        assert connection.exec_driver_sql(
            "SELECT id, analysis_id, submission_id FROM joesandbox_submissions"
        ).one() == ("old", "1001", None)
    engine.dispose()


@pytest.mark.parametrize("protect", [False, True])
@pytest.mark.parametrize("artifact", ["file", "zip", "encrypted_zip", "nested_zip"])
def test_original_artifact_storage_integrity(monkeypatch, tmp_path, protect, artifact):
    # The smoke suite substitutes a ZIP shim. Use real AES for these fixtures.
    monkeypatch.delitem(sys.modules, "pyzipper", raising=False)
    pyzipper = importlib.import_module("pyzipper")
    monkeypatch.setattr(settings, "storage_path", tmp_path)
    source = b"Harmless JoeSandbox fixture."
    filename = "original.txt"

    if artifact in {"encrypted_zip", "nested_zip"}:
        original = io.BytesIO()
        with pyzipper.AESZipFile(original, "w", encryption=pyzipper.WZ_AES) as archive:
            archive.setpassword(b"fixture-inner-password")
            archive.writestr("original.txt", source)
        source = original.getvalue()

    if artifact in {"zip", "nested_zip"}:
        original = io.BytesIO()
        with zipfile.ZipFile(original, "w") as archive:
            archive.writestr("nested.zip" if artifact == "nested_zip" else "original.txt", source)
        source = original.getvalue()

    if artifact != "file":
        filename = "original.zip"

    stored = asyncio.run(save_upload(
        UploadFile(io.BytesIO(source), filename=filename),
        protect_with_password=protect, archive_password="fixture-dropzone-password",
    ))
    assert stored.original_filename == filename
    assert stored.is_archived is protect
    assert stored.size == len(source)
    path = resolve_storage_file(stored.stored_filename)
    before = path.read_bytes()
    if stored.is_archived:
        with pyzipper.AESZipFile(path) as archive:
            assert archive.namelist() == [filename]
            assert archive.infolist()[0].flag_bits & 1
            original_bytes = archive.read(filename, pwd=stored.archive_password.encode())
    else:
        original_bytes = before

    assert original_bytes == source
    assert all(
        getattr(stored, algorithm) == hashlib.new(algorithm, original_bytes, usedforsecurity=False).hexdigest()
        for algorithm in ("md5", "sha1", "sha256")
    )
    assert path.read_bytes() == before
