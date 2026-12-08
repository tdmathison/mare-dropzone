import asyncio
import hashlib
import importlib
import io
import re
import ssl
import sys
import zipfile
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect, select
from sqlalchemy.exc import SQLAlchemyError

from starlette.datastructures import UploadFile

from test_acquisition import csrf, login
from test_smoke import create_admin

from app import joesandbox, main
from app.config import settings
from app.database import SessionLocal, engine, initialize_schema
from app.features import JOESANDBOX, feature_state
from app.main import app
from app.models import AuditEvent, FeatureSettings, JoeSandboxSubmission, Role, StoredFile, User
from app.rbac import USER_ROLE
from app.security import hash_password
from app.storage import resolve_storage_file, save_upload, verified_original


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
        if request.url.path.endswith("/submission/new"):
            result = state["submit"]
            if isinstance(result, Exception):
                raise result
            return result
        if request.url.path.endswith("/submission/info"):
            return httpx.Response(200, json={"data": state["info"]})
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


def test_file_dialog_authorization_and_history(transport, monkeypatch, caplog):
    state, requests = transport
    payload = b"Harmless DropZone fixture."
    with TestClient(app) as client:
        create_admin()
        login(client)
        upload = client.post("/upload", data={"csrf_token": csrf(client.get("/"))}, files={"sample": ("joe.txt", payload)})
        assert upload.status_code in {200, 201}
        assert "data-file-delete" in upload.text
        assert "data-joesandbox-open" not in upload.text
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
        immediate = client.post(
            "/upload", data={"csrf_token": csrf(client.get("/"))},
            files={"sample": ("joe-immediate.txt", payload)},
        )
        assert immediate.status_code == 200
        assert immediate.text.count("data-joesandbox-dialog") == 1
        assert immediate.text.count("data-file-delete") == 1
        assert immediate.text.index(">DOWNLOAD</a>") < immediate.text.index(">DELETE</button>") < immediate.text.index("data-joesandbox-open")
        immediate_detail = re.search(r'data-joesandbox-history="([^"]+)"', immediate.text)[1]
        assert f'action="{immediate_detail}/joesandbox"' in immediate.text
        assert client.get(f"{immediate_detail}/joesandbox/systems").status_code == 200
        assert client.post(f"{immediate_detail}/delete", data={"csrf_token": "invalid"}).status_code == 403
        deleted = client.post(
            f"{immediate_detail}/delete", data={"csrf_token": csrf(immediate)}, follow_redirects=False,
        )
        assert deleted.status_code == 303
        assert deleted.headers["location"].startswith("/admin/files?deleted=")
        page = client.get(detail)
        assert "<dialog" in page.text
        assert "Submit to JoeSandbox" in page.text
        assert "I am authorized to disclose this file" in page.text
        assert '<input type="checkbox" name="terms_accepted" value="yes" required>' in page.text
        terms_url = "https://jbxcloud.joesecurity.org/download/termsandconditions.pdf"
        assert f'href="{terms_url}" target="_blank" rel="noopener noreferrer"' in page.text
        assert client.get(systems).json() == {"systems": [
            {"id": "custom-system", "name": "Custom System"},
            {"id": "second-system", "name": "second-system"},
        ]}
        form = {"csrf_token": csrf(page), "system_id": "custom-system"}
        assert client.post(submit, data=form).status_code == 422
        form["confirmed"] = "yes"
        before = len(requests)
        for value in ({}, {"terms_accepted": "no"}):
            response = client.post(submit, data={**form, **value})
            assert response.status_code == 422
            assert "Accept the JoeSandbox Terms and Conditions" in response.json()["detail"]
        assert len(requests) == before
        with SessionLocal() as db:
            assert db.scalar(select(AuditEvent).where(
                AuditEvent.file_id == file_id, AuditEvent.event_type == "JOESANDBOX_TERMS_ACCEPTED",
            )) is None
        form["terms_accepted"] = "yes"
        assert "Reopen the submission dialog" in client.post(submit, data=form).json()["detail"]
        assert len(requests) == before
        form["terms_document"] = terms_url
        assert client.post(submit, data={**form, "system_id": "missing"}).json()["code"] == "invalid_system"
        assert all(request.url.path == "/api/v2/server/systems" for request in requests)
        with SessionLocal() as db:
            path = resolve_storage_file(db.get(StoredFile, file_id).stored_filename)
        original_storage = path.read_bytes()
        path.write_bytes(b"corrupt fixture")
        assert client.post(submit, data=form).json()["code"] == "artifact_integrity"
        assert all(request.url.path.endswith("/server/systems") for request in requests)
        path.write_bytes(original_storage)

        state["submit"] = httpx.Response(429, json={"errors": [{"code": 7, "message": KEY}]})
        assert client.post(submit, data=form).json()["code"] == "quota_or_rate_limit"
        state["submit"] = httpx.Response(
            415, headers={"Content-Type": "text/html; charset=utf-8", "X-Request-ID": "req-fixture-415"},
            text=f"<html>proxy rejected the request: {KEY}</html>",
        )
        rejected = client.post(submit, data=form)
        assert rejected.json()["message"] == "JoeSandbox rejected the submission (HTTP 415)."
        assert "http_status=415 provider_error_code=- content_type=text/html response_json=invalid" in caplog.text
        assert "errors_array=unknown provider_request_id=req-fixture-415" in caplog.text
        assert KEY not in caplog.text and KEY not in rejected.text
        state["submit"] = httpx.ReadTimeout("fixture upload timeout")
        before = len(requests)
        failure = client.post(submit, data=form)
        assert failure.status_code == 504
        assert failure.json()["code"] == "submission_outcome_uncertain"
        assert len(requests) == before + 2
        with SessionLocal() as db:
            assert list(db.scalars(select(JoeSandboxSubmission))) == []

        original_audit = main.record_event

        def fail_confirmation(db, request, event_type, **kwargs):
            if event_type == "JOESANDBOX_SUBMISSION_CONFIRMED":
                db.flush()
                raise SQLAlchemyError("simulated confirmation commit failure")
            return original_audit(db, request, event_type, **kwargs)

        state["submit"] = httpx.Response(200, json={"data": {"submission_id": "not-saved"}})
        with monkeypatch.context() as changes:
            changes.setattr(main, "record_event", fail_confirmation)
            failed_save = client.post(submit, data=form)
        assert failed_save.status_code == 500
        assert failed_save.json()["code"] == "submission_not_saved"
        assert "not-saved" in failed_save.json()["message"]
        with SessionLocal() as db:
            assert list(db.scalars(select(JoeSandboxSubmission))) == []

        for submission_id in ("submission-1001", "submission-1002", "1003"):
            state["submit"] = httpx.Response(200, json={"data": {"submission_id": submission_id}})
            accepted = client.post(submit, data={**form, "comments": "browser-override"})
            assert accepted.status_code == 201, accepted.text
            assert accepted.json()["submission_id"] == submission_id
        multipart = requests[-1].content
        assert requests[-1].url.path == "/api/v2/submission/new"
        assert b'name="systems[]"' in multipart and b"custom-system" in multipart
        assert b'name="sample"; filename="joe.txt"' in multipart
        assert b'name="accept-tac"\r\n\r\n1\r\n' in multipart
        assert multipart.count(b'name="comments"') == 1
        assert b'name="comments"\r\n\r\nMARE DZ\r\n' in multipart
        assert b"browser-override" not in multipart
        with SessionLocal() as db:
            acceptance = db.scalar(select(AuditEvent).where(
                AuditEvent.file_id == file_id, AuditEvent.event_type == "JOESANDBOX_TERMS_ACCEPTED",
            ))
            assert acceptance.username == "tester"
            assert acceptance.detail == terms_url
        assert payload in multipart and KEY.encode() in multipart
        assert path.read_bytes() == original_storage

        with SessionLocal() as db:
            rows = list(db.scalars(select(JoeSandboxSubmission)))
            assert len(rows) == 3
            assert all(row.state == "confirmed" and row.username == "tester" and row.file_id == file_id for row in rows)
            assert all(row.system_id == "custom-system" and row.system_name == "Custom System" for row in rows)
            row = next(row for row in rows if row.submission_id == "submission-1001")
            refresh = f"{submit}/{row.id}/refresh"

        assert 'Refresh analysis' in client.get(detail).text
        state["info"] = {"submission_id": "unrelated", "analyses": []}
        assert client.post(refresh, data=form).json()["code"] == "provider_response"
        state["info"] = {"submission_id": "submission-1001", "analyses": []}
        assert "<td>Pending</td>" in client.post(refresh, data=form).text
        assert parse_qs(requests[-1].content.decode()) == {
            "apikey": [KEY], "submission_id": ["submission-1001"], "include-reverser-analyses": ["0"],
        }
        assert save(client, api_url=API).status_code == 200
        state["info"]["analyses"] = [
            {"webid": "1002", "analysisid": "5002", "runs": [{"system": "second-system"}]},
            {"webid": "1001", "analysisid": "5001", "runs": [{"system": "custom-system"}]},
        ]
        refreshed = client.post(refresh, data=form)
        assert 'href="https://jbxcloud.joesecurity.org/analysis/5001"' in refreshed.text
        assert "<td>1001</td>" in refreshed.text
        assert "<td>5001</td>" not in refreshed.text
        assert save(client, enabled="on", api_url=API).status_code == 200

        state["error"] = httpx.ReadTimeout("internal provider details")
        failure = client.post(submit, data=form)
        assert failure.status_code == 504
        assert failure.json()["code"] == "timeout"
        assert "internal provider details" not in failure.text
        assert save(client, api_url=API).status_code == 200

    with TestClient(app) as client:
        login(client, "joe-reader")
        page = client.get(detail)
        assert "data-joesandbox-open" not in page.text
        assert "submission-1001" in page.text and "submission-1002" in page.text
        assert "<td>1001</td>" in page.text
        assert "<td>1003</td>" in page.text and "<td>Pending</td>" in page.text
        assert KEY not in page.text
        assert 'href="https://jbxcloud.joesecurity.org/analysis/5001" target="_blank"' in page.text
        assert "outside.example" not in page.text
        assert client.get(systems).status_code == 403
        assert client.post(submit, data=form).status_code == 403
        assert client.post(refresh, data=form).status_code == 403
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


@pytest.mark.parametrize(("status", "code", "description"), [
    (400, 12, ""),
    (404, 8, " Unknown endpoint."),
    (405, None, ""),
    (413, None, ""),
    (415, None, ""),
    (422, 3, " Invalid parameter."),
])
def test_submission_rejection_diagnostics(status, code, description, caplog):
    response = httpx.Response(status, json={"errors": [{"code": code, "message": KEY}]},
                              headers={"X-Correlation-ID": "corr-test-123"})
    suffix = f", provider error code {code}" if code is not None else ""
    with pytest.raises(joesandbox.JoeSandboxError) as caught:
        joesandbox._confirmed_submission_id(response, KEY)

    assert caught.value.code == "submission_rejected"
    assert str(caught.value) == f"JoeSandbox rejected the submission (HTTP {status}{suffix}).{description}"
    assert f"http_status={status} provider_error_code={code if code is not None else '-'}" in caplog.text
    assert "content_type=application/json response_json=valid errors_array=true" in caplog.text
    assert "provider_request_id=corr-test-123" in caplog.text
    assert KEY not in caplog.text


def test_rejection_omits_sensitive_or_malformed_fields(caplog):
    response = httpx.Response(
        400,
        json={"errors": {"code": KEY}, "authorization": "Bearer sensitive"},
        headers={"Content-Type": f"text/{KEY}", "X-Request-ID": f"req-{KEY}", "Authorization": "Bearer sensitive"},
    )
    with pytest.raises(joesandbox.JoeSandboxError, match=r"HTTP 400\)"):
        joesandbox._confirmed_submission_id(response, KEY)
    assert "provider_error_code=- content_type=other response_json=valid errors_array=false provider_request_id=-" in caplog.text
    assert KEY not in caplog.text and "Bearer sensitive" not in caplog.text


@pytest.mark.parametrize("code", [True, "4", "fixture-secret", 1.5, 1000000])
def test_rejection_omits_invalid_codes(code, caplog):
    response = httpx.Response(400, json={"errors": [{"code": code}]})
    with pytest.raises(joesandbox.JoeSandboxError) as caught:
        joesandbox._confirmed_submission_id(response, KEY)
    assert caught.value.code == "submission_rejected"
    assert "provider error code" not in str(caught.value)
    assert "provider_error_code=-" in caplog.text

@pytest.mark.parametrize(("provider_message", "expected", "hidden_values"), [
    ("The selected system does not accept this sample type.", "The selected system does not accept this sample type.", ()),
    (None, "", ()),
    ({"message": "nested-sensitive-value"}, "", ("nested-sensitive-value",)),
    (["list-sensitive-value"], "", ("list-sensitive-value",)),
    (f"Rejected the supplied value {KEY.upper()}.", "Rejected the supplied value [redacted]", (KEY.upper(),)),
    ("Rejected. Archive password: this is a sensitive password", "Rejected. [redacted]", ("this is a sensitive password",)),
    ("Rejected. File path: /private/user documents/sample", "Rejected. [redacted]", ("/private/user documents/sample",)),
    (r"Cannot open C:\Private Documents\sample", "", ("Private Documents",)),
    ("Rejected. Authorization: Bearer another-sensitive-value", "Rejected. [redacted]", ("another-sensitive-value",)),
    ("Rejected. User email is analyst@example.test", "Rejected. [redacted]", ("analyst@example.test",)),
    ("Rejected.\x00\r\nCheck the system.\u202e", "Rejected. Check the system.", ()),
])
def test_provider_error_message_diagnostics(provider_message, expected, hidden_values, caplog):
    error = {"code": 1}
    if provider_message is not None:
        error["message"] = provider_message
    response = httpx.Response(400, json={"errors": [error, {"message": "ignore-other-errors"}]})
    with pytest.raises(joesandbox.JoeSandboxError) as caught:
        joesandbox._confirmed_submission_id(response, KEY)

    assert caught.value.code == "submission_rejected"
    prefix = "JoeSandbox rejected the submission (HTTP 400, provider error code 1)."
    assert str(caught.value) == (f"{prefix} {expected}" if expected else prefix)
    if expected:
        assert f"provider_error_message={expected!r}" in caplog.text
    for hidden in (*hidden_values, "ignore-other-errors", "\r", "\x00", "\u202e"):
        assert hidden not in caplog.text and hidden not in str(caught.value)


def test_provider_error_message_length_is_bounded(caplog):
    long_message = "Submission could not be accepted. " * 100
    response = httpx.Response(400, json={"errors": [{"code": 1, "message": long_message}]})
    with pytest.raises(joesandbox.JoeSandboxError) as caught:
        joesandbox._confirmed_submission_id(response, KEY)
    description = str(caught.value).split("code 1). ", 1)[1]
    assert len(description) <= joesandbox.PROVIDER_MESSAGE_LIMIT
    assert description.endswith("…")
    assert f"provider_error_message={description!r}" in caplog.text
    assert long_message not in caplog.text


def test_success_returns_submission_id_without_rejection_log(caplog):
    response = httpx.Response(200, json={"data": {"submission_id": "submission-1001"}})
    assert joesandbox._confirmed_submission_id(response, KEY) == "submission-1001"
    assert not caplog.records


def test_submission_id_migration_preserves_history(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'legacy.db'}")
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TABLE joesandbox_submissions (id VARCHAR(36) PRIMARY KEY, analysis_id VARCHAR(64) NOT NULL)"
        )
        connection.exec_driver_sql("INSERT INTO joesandbox_submissions VALUES ('old', '1001')")
        connection.exec_driver_sql(
            "CREATE TABLE files (id VARCHAR(36) PRIMARY KEY, download_token VARCHAR(128) NOT NULL)"
        )
        connection.exec_driver_sql("INSERT INTO files VALUES ('legacy-file', 'old-download-token')")
    initialize_schema(engine)
    initialize_schema(engine)
    with engine.connect() as connection:
        columns = inspect(connection).get_columns("joesandbox_submissions")
        by_name = {column["name"]: column for column in columns}
        assert by_name["submission_id"]["nullable"] and by_name["service_url"]["nullable"]
        assert connection.exec_driver_sql(
            "SELECT id, analysis_id, submission_id FROM joesandbox_submissions"
        ).one() == ("old", "1001", None)
        assert connection.exec_driver_sql(
            "SELECT download_token, details_token FROM files"
        ).one() == ("old-download-token", None)
        assert any(index["name"] == "ix_files_details_token" and index["unique"]
                   for index in inspect(connection).get_indexes("files"))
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
    with verified_original(stored) as snapshot:
        original_bytes = snapshot.read()
    assert original_bytes == source
    assert all(
        getattr(stored, algorithm) == hashlib.new(algorithm, original_bytes, usedforsecurity=False).hexdigest()
        for algorithm in ("md5", "sha1", "sha256")
    )
    assert path.read_bytes() == before


def test_terms_prompt_applies_to_cloud_and_explicit_custom_hosts(monkeypatch):
    monkeypatch.setattr(settings, "joesandbox_accept_terms", False)
    assert joesandbox.submission_terms_url("https://www.joesandbox.com/api") == "https://www.joesandbox.com/tandc"
    assert joesandbox.submission_terms_url(SECOND_API) is None
    monkeypatch.setattr(settings, "joesandbox_accept_terms", True)
    assert joesandbox.submission_terms_url(SECOND_API) == joesandbox.submission_terms_url(API)


def test_upload_only_and_anonymous_cannot_manage_upload_result():
    with TestClient(app) as client:
        create_admin()
        with SessionLocal() as db:
            role = Role(name="fixture-upload-only", permissions="upload")
            db.add(role)
            db.flush()
            db.add(User(username="fixture-uploader", password_hash=hash_password("correct-horse-battery-staple"), role_id=role.id))
            db.commit()
        for username in (None, "fixture-uploader"):
            if username:
                login(client, username)
            page = client.post(
                "/upload", data={"csrf_token": csrf(client.get("/"))},
                files={"sample": ("restricted-fixture.txt", b"Harmless upload fixture.")},
            )
            assert page.status_code == 200
            assert ">DOWNLOAD</a>" in page.text
            assert "data-file-delete" not in page.text
            assert "data-joesandbox-dialog" not in page.text
            assert "data-joesandbox-history" not in page.text


def test_dashboard_and_files_share_details_and_confirmed_submission_counts():
    with TestClient(app) as client:
        create_admin()
        login(client)
        ids = {}
        for label in ("plain", "pending", "multiple", "rejected"):
            filename = f"listing-{label}.txt"
            page = client.post(
                "/upload", data={"csrf_token": csrf(client.get("/"))},
                files={"sample": (filename, b"Harmless listing fixture.")},
            )
            assert page.status_code == 200
            with SessionLocal() as db:
                ids[label] = db.scalar(select(StoredFile.id).where(StoredFile.original_filename == filename))

        with SessionLocal() as db:
            assert not feature_state(db, JOESANDBOX).enabled
            for label, analysis_id, state in [
                ("pending", "", "confirmed"),
                ("multiple", "", "confirmed"),
                ("multiple", "101", "confirmed"),
                ("multiple", "102", None),
                ("rejected", "", "rejected"),
            ]:
                db.add(JoeSandboxSubmission(
                    file_id=ids[label], submission_id=f"fixture-{label}-{analysis_id}",
                    system_id="fixture", system_name="Fixture", username="tester",
                    analysis_id=analysis_id, analysis_url="", state=state,
                ))
            for username, permissions in [("listing-dashboard-only", "dashboard"), ("listing-reader", "dashboard,files")]:
                role = Role(name=username, permissions=permissions)
                db.add(role)
                db.flush()
                db.add(User(username=username, password_hash=hash_password("correct-horse-battery-staple"), role_id=role.id))
            db.commit()

        queries = []

        def capture(_conn, _cursor, statement, _params, _context, _executemany):
            if "joesandbox_submissions" in statement:
                queries.append(statement)

        event.listen(engine, "before_cursor_execute", capture)
        try:
            for route in ("/admin", "/admin/files?q=listing-"):
                queries.clear()
                page = client.get(route)
                assert page.status_code == 200
                assert len(queries) == 1
                assert "GROUP BY" in queries[0]
                for label, file_id in ids.items():
                    count_label = {"pending": "1 JoeSandbox submission", "multiple": "3 JoeSandbox submissions"}.get(label)
                    action = f'<a class="small-action" href="/admin/files/{file_id}"'
                    if count_label:
                        action += f' title="{count_label}" aria-label="Details, {count_label}"'
                    assert page.text.count(f"{action}>DETAILS</a>") == 1
        finally:
            event.remove(engine, "before_cursor_execute", capture)

        client.cookies.clear()
        login(client, "listing-reader")
        assert "3 JoeSandbox submissions" in client.get("/admin").text
        detail = client.get(f"/admin/files/{ids['multiple']}")
        assert detail.status_code == 200
        assert "JoeSandbox Submissions" in detail.text

        client.cookies.clear()
        login(client, "listing-dashboard-only")
        page = client.get("/admin")
        assert page.status_code == 200
        assert "JoeSandbox submission" not in page.text
        assert "/admin/files/" not in page.text
        assert client.get("/admin/files").status_code == 403
        assert client.get(f"/admin/files/{ids['multiple']}").status_code == 403

        client.cookies.clear()
        login(client)
        for file_id in ids.values():
            detail = client.get(f"/admin/files/{file_id}")
            assert detail.status_code == 200
            assert client.post(
                f"/admin/files/{file_id}/delete", data={"csrf_token": csrf(detail)},
                follow_redirects=False,
            ).status_code == 303


def test_anonymous_joesandbox_is_opt_in_file_specific_and_bounded(transport):
    from test_private_file_details import private_link

    provider, requests = transport
    terms = "https://jbxcloud.joesecurity.org/download/termsandconditions.pdf"
    with TestClient(app) as client:
        create_admin()
        login(client)
        assert save(client, enabled="on", api_url=API, credential=KEY).status_code == 200
        assert "Allow anonymous JoeSandbox access" in client.get("/account/features").text
        with SessionLocal() as db:
            assert not feature_state(db, JOESANDBOX).options.allow_anonymous

        client.cookies.clear()
        upload_form = {"csrf_token": csrf(client.get("/"))}
        upload = client.post("/upload", data=upload_form, files={"sample": ("before-opt-in.txt", b"Harmless fixture")})
        first_details = private_link(upload, "file-details-url")
        first_download = private_link(upload, "download-url")
        assert "data-joesandbox-open" not in upload.text
        assert "data-joesandbox-open" not in client.get(first_details).text
        assert client.get(f"{first_details}/joesandbox/systems").status_code == 403
        assert client.post(SETTINGS, data={"allow_anonymous": "on"}).status_code == 401
        assert not requests

        login(client)
        assert save(client, enabled="on", api_url=API, allow_anonymous="on").status_code == 200
        with SessionLocal() as db:
            assert feature_state(db, JOESANDBOX).options.allow_anonymous

    with TestClient(app) as client:
        details = client.get(first_details)
        assert details.status_code == 200
        assert details.text.count("data-joesandbox-dialog") == 1
        assert f'action="{first_details.removeprefix("http://testserver")}/joesandbox"' in details.text
        assert "data-file-delete" not in details.text and "data-joesandbox-history" not in details.text
        assert KEY not in details.text
        assert client.get("/admin/files", follow_redirects=False).status_code == 303
        assert client.get("/admin", follow_redirects=False).status_code == 303

        other_uploads = [
            client.post("/upload", data={"csrf_token": csrf(client.get("/"))},
                        files={"sample": (name, b"Other harmless fixture")})
            for name in ("second-opt-in.txt", "third-opt-in.txt")
        ]
        assert all("data-joesandbox-open" in page.text and KEY not in page.text for page in other_uploads)
        second_details, third_details = [private_link(page, "file-details-url") for page in other_uploads]
        with SessionLocal() as db:
            first_id = db.scalar(select(StoredFile.id).where(StoredFile.original_filename == "before-opt-in.txt"))
            second_id = db.scalar(select(StoredFile.id).where(StoredFile.original_filename == "second-opt-in.txt"))

        submit = f"{first_details}/joesandbox"
        systems = f"{submit}/systems"
        form = {"csrf_token": csrf(details), "system_id": "custom-system", "file_id": second_id}
        assert client.get(systems).status_code == 403
        assert client.get(f"{first_download.replace('/d/', '/f/')}/joesandbox/systems",
                          headers={"X-CSRF-Token": form["csrf_token"]}).status_code == 404
        assert client.post(f"/f/{first_id}/joesandbox", data=form).status_code == 404
        assert client.post(f"{first_details}/{second_id}/joesandbox", data=form).status_code == 404
        assert client.get(systems, headers={"X-CSRF-Token": form["csrf_token"]}).status_code == 200
        assert client.post(submit, data={**form, "csrf_token": "incorrect"}).status_code == 403
        assert client.post(submit, data=form).status_code == 422
        form["confirmed"] = "yes"
        assert client.post(submit, data=form).status_code == 422
        form.update(terms_accepted="yes", terms_document=terms)

        provider["submit"] = httpx.Response(200, json={"data": {"submission_id": "anonymous-1001"}})
        response = client.post(submit, data={**form, "comments": "browser-override"})
        multipart = requests[-1].content
        assert multipart.count(b'name="comments"') == 1
        assert b'name="comments"\r\n\r\nMARE DZ\r\n' in multipart
        assert b"browser-override" not in multipart
        assert response.status_code == 201
        assert KEY not in response.text
        before = len(requests)
        assert client.post(submit, data=form).status_code == 409
        assert len(requests) == before
        assert "data-joesandbox-open" not in client.get(first_details).text
        assert "anonymous-1001" not in client.get(first_details).text
        with SessionLocal() as db:
            row = db.scalar(select(JoeSandboxSubmission).where(JoeSandboxSubmission.submission_id == "anonymous-1001"))
            assert row.file_id == first_id and row.username == "anonymous"
            assert db.scalar(select(AuditEvent).where(
                AuditEvent.event_type == "JOESANDBOX_ANONYMOUS_SUBMISSION_ATTEMPT", AuditEvent.file_id == first_id,
            )).username == "anonymous"

        provider["submit"] = httpx.ReadTimeout("uncertain anonymous operation")
        assert client.post(f"{second_details}/joesandbox", data=form).json()["code"] == "submission_outcome_uncertain"
        before = len(requests)
        assert client.post(f"{second_details}/joesandbox", data=form).status_code == 409
        assert client.post(f"{third_details}/joesandbox", data=form).status_code == 429
        assert len(requests) == before

        login(client)
        assert client.post(f"{third_details}/joesandbox", data=form).status_code == 403
        assert save(client, enabled="on", api_url=API).status_code == 200
        client.cookies.clear()
        assert client.get(third_details).status_code == 200
        assert "data-joesandbox-open" not in client.get(third_details).text
        assert client.post(f"{third_details}/joesandbox", data=form).status_code == 403
