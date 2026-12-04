import hashlib
import os
import re
import tempfile
from pathlib import Path
import zipfile
import types
import sys


class _FakeAESZipFile(zipfile.ZipFile):
    def setpassword(self, _password):
        return None

    def setencryption(self, *_args, **_kwargs):
        return None


# CI packaging environments may not have the runtime encryption dependency
# installed. This shim exercises DropZone's archive workflow with stdlib ZIPs;
# production installs real pyzipper from requirements.txt.
sys.modules.setdefault(
    "pyzipper",
    types.SimpleNamespace(
        AESZipFile=_FakeAESZipFile,
        ZIP_DEFLATED=zipfile.ZIP_DEFLATED,
        WZ_AES=object(),
    ),
)


class _FakePasswordHash:
    @classmethod
    def recommended(cls):
        return cls()

    def hash(self, password):
        return "test$" + password

    def verify(self, password, password_hash):
        return password_hash == "test$" + password


sys.modules.setdefault("pwdlib", types.SimpleNamespace(PasswordHash=_FakePasswordHash))


TEST_ROOT = Path(tempfile.mkdtemp(prefix="dropzone-test-"))
os.environ["DROPZONE_ENV_FILE"] = os.devnull
os.environ["DROPZONE_ENVIRONMENT"] = "development"
os.environ["DROPZONE_DATABASE_URL"] = f"sqlite:///{TEST_ROOT / 'dropzone.db'}"
os.environ["DROPZONE_STORAGE_PATH"] = str(TEST_ROOT / "files")
os.environ["DROPZONE_SESSION_SECRET"] = "test-session-secret-that-is-long-enough-for-tests"
os.environ["DROPZONE_SESSION_HTTPS_ONLY"] = "false"
os.environ["DROPZONE_ALLOWED_HOSTS"] = "testserver,localhost,127.0.0.1"
os.environ["DROPZONE_ENABLE_DOCS"] = "true"

from fastapi.testclient import TestClient  # noqa: E402

from app.database import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.models import ApplicationSettings, Role, StoredFile, User  # noqa: E402
from app.security import hash_password  # noqa: E402
from app.rbac import ADMINISTRATOR_ROLE, USER_ROLE  # noqa: E402


def create_admin():
    with SessionLocal() as db:
        if db.query(User).filter(User.username == "tester").first() is None:
            role = db.query(Role).filter(Role.name == ADMINISTRATOR_ROLE).first()
            db.add(User(
                username="tester",
                password_hash=hash_password("correct-horse-battery-staple"),
                role_id=role.id,
            ))
            db.commit()


def assert_active_navigation(response, href):
    assert response.status_code == 200
    main_navigation = re.sub(r'<nav class="route-tabs"[^>]*>.*?</nav>', '', response.text, flags=re.S)
    assert re.findall(r'<a href="([^"]+)"[^>]* aria-current="page"', main_navigation) == [href]


def test_health_upload_login_and_admin_inventory():
    with TestClient(app) as client:
        health = client.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json()["version"] == "1.0"

        page = client.get("/")
        assert page.status_code == 200
        csrf = client.cookies.get("dropzone_session")
        assert csrf is not None

        # Extract CSRF from rendered HTML without introducing a parser dependency.
        marker = 'name="csrf_token" value="'
        token = page.text.split(marker, 1)[1].split('"', 1)[0]
        upload = client.post(
            "/upload",
            data={"csrf_token": token},
            files={"sample": ("sample.bin", b"MZ-test-data", "application/octet-stream")},
        )
        assert upload.status_code == 200
        assert "sample.bin" in upload.text
        assert 'data-copy-target="download-url"' in upload.text
        assert "Password-protected ZIP" in upload.text
        assert "infected" in upload.text
        with SessionLocal() as db:
            stored = db.query(StoredFile).filter(StoredFile.original_filename == "sample.bin").first()
            assert stored is not None
            file_id = stored.id
            assert stored.is_archived is True
            assert stored.archive_password == "infected"
            assert stored.sha256 == __import__("hashlib").sha256(b"MZ-test-data").hexdigest()
            assert stored.stored_filename.endswith(".zip")
            assert Path(os.environ["DROPZONE_STORAGE_PATH"], stored.stored_filename).is_file()

        create_admin()
        login_page = client.get("/login")
        login_csrf = login_page.text.split(marker, 1)[1].split('"', 1)[0]
        login = client.post(
            "/login",
            data={
                "username": "tester",
                "password": "correct-horse-battery-staple",
                "csrf_token": login_csrf,
                "next": "/admin/files",
            },
            follow_redirects=True,
        )
        assert login.status_code == 200
        assert "sample.bin" in login.text
        assert_active_navigation(login, "/admin/files")
        assert_active_navigation(client.get(f"/admin/files/{file_id}?q=/admin/users"), "/admin/files")


def test_active_navigation_for_each_admin_destination():
    marker = 'name="csrf_token" value="'
    with TestClient(app) as client:
        create_admin()
        page = client.get("/login?next=/admin/users")
        assert_active_navigation(page, "/login")
        csrf = page.text.split(marker, 1)[1].split('"', 1)[0]
        client.post(
            "/login",
            data={
                "username": "tester",
                "password": "correct-horse-battery-staple",
                "csrf_token": csrf,
            },
        )
        for href in (
            "/admin", "/admin/files", "/admin/pastes", "/admin/audit", "/",
            "/admin/api", "/admin/users", "/admin/roles", "/account", "/paste",
        ):
            assert_active_navigation(client.get(href), href)
            assert_active_navigation(client.get(f"{href}?q=/admin/api"), href)

        page = client.get("/paste")
        csrf = page.text.split(marker, 1)[1].split('"', 1)[0]
        client.post(
            "/paste",
            data={"title": "navigation-test", "syntax": "text", "content": "example", "csrf_token": csrf},
        )
        pastes = client.get("/admin/pastes")
        detail = re.search(r'href="(/admin/pastes/[^"]+)">navigation-test</a>', pastes.text)
        assert detail is not None
        assert_active_navigation(client.get(detail[1]), "/admin/pastes")

        output = client.post(
            "/upload",
            data={"csrf_token": csrf},
            files={"sample": ("navigation.txt", b"example")},
        )
        assert_active_navigation(output, "/")


def test_production_runtime_validation_rejects_insecure_settings():
    from app.config import Settings

    insecure = Settings(
        environment="production",
        session_secret="short",
        session_https_only=False,
        allowed_hosts="*",
        _env_file=None,
    )
    try:
        insecure.validate_runtime()
    except RuntimeError:
        pass
    else:
        raise AssertionError("Production validation should reject insecure settings")


def test_user_management_and_forced_password_change():
    from sqlalchemy import select
    from app.models import User

    marker = 'name="csrf_token" value="'
    with TestClient(app) as client:
        create_admin()
        login_page = client.get("/login")
        login_csrf = login_page.text.split(marker, 1)[1].split('"', 1)[0]
        login = client.post(
            "/login",
            data={
                "username": "tester",
                "password": "correct-horse-battery-staple",
                "csrf_token": login_csrf,
                "next": "/admin/users",
            },
            follow_redirects=True,
        )
        assert login.status_code == 200
        assert "USER ACCOUNTS" in login.text

        csrf = login.text.split(marker, 1)[1].split('"', 1)[0]
        with SessionLocal() as db:
            user_role = db.query(Role).filter(Role.name == USER_ROLE).first()
            user_role_id = user_role.id
        created = client.post(
            "/admin/users",
            data={"username": "analyst-test", "role_id": user_role_id, "csrf_token": csrf},
        )
        assert created.status_code == 200
        assert "TEMPORARY PASSWORD" in created.text
        assert_active_navigation(created, "/admin/users")

        secret_marker = '<code class="token-secret">'
        temporary_password = created.text.split(secret_marker, 1)[1].split("</code>", 1)[0]
        assert len(temporary_password) == 12

        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.username == "analyst-test"))
            assert user is not None
            assert user.must_change_password is True
            assert user.is_active is True

        csrf = created.text.split(marker, 1)[1].split('"', 1)[0]
        client.post("/logout", data={"csrf_token": csrf})

        login_page = client.get("/login")
        login_csrf = login_page.text.split(marker, 1)[1].split('"', 1)[0]
        forced = client.post(
            "/login",
            data={
                "username": "analyst-test",
                "password": temporary_password,
                "csrf_token": login_csrf,
                "next": "/admin/files",
            },
            follow_redirects=True,
        )
        assert "PASSWORD CHANGE REQUIRED" in forced.text

        blocked = client.get("/admin/files", follow_redirects=False)
        assert blocked.status_code == 303
        assert blocked.headers["location"].startswith("/account")

        csrf = forced.text.split(marker, 1)[1].split('"', 1)[0]
        changed = client.post(
            "/account/password",
            data={
                "current_password": temporary_password,
                "new_password": "replacement-password-123",
                "confirm_password": "replacement-password-123",
                "csrf_token": csrf,
            },
            follow_redirects=True,
        )
        assert changed.status_code == 200
        assert "Password updated successfully" in changed.text

        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.username == "analyst-test"))
            assert user.must_change_password is False
            assert user.last_login_at is not None


def test_roles_and_feature_enforcement():
    from sqlalchemy import select
    marker = 'name="csrf_token" value="'
    with TestClient(app) as client:
        create_admin()
        login_page = client.get("/login")
        login_csrf = login_page.text.split(marker, 1)[1].split('"', 1)[0]
        login = client.post(
            "/login",
            data={
                "username": "tester",
                "password": "correct-horse-battery-staple",
                "csrf_token": login_csrf,
                "next": "/admin/roles",
            },
            follow_redirects=True,
        )
        assert login.status_code == 200
        assert "CREATE ROLE" in login.text

        csrf = login.text.split(marker, 1)[1].split('"', 1)[0]
        created = client.post(
            "/admin/roles",
            data={
                "name": "Analyst",
                "permissions": ["dashboard", "files", "pastes"],
                "csrf_token": csrf,
            },
            follow_redirects=True,
        )
        assert created.status_code == 200
        assert "Analyst" in created.text

        with SessionLocal() as db:
            role = db.scalar(select(Role).where(Role.name == "Analyst"))
            assert role is not None
            analyst = User(
                username="rbac-analyst",
                password_hash=hash_password("analyst-password-123"),
                role_id=role.id,
            )
            db.add(analyst)
            db.commit()

        csrf = created.text.split(marker, 1)[1].split('"', 1)[0]
        client.post("/logout", data={"csrf_token": csrf})
        login_page = client.get("/login")
        login_csrf = login_page.text.split(marker, 1)[1].split('"', 1)[0]
        analyst_login = client.post(
            "/login",
            data={
                "username": "rbac-analyst",
                "password": "analyst-password-123",
                "csrf_token": login_csrf,
                "next": "/admin",
            },
            follow_redirects=True,
        )
        assert analyst_login.status_code == 200
        assert "FILES" in analyst_login.text
        assert "PASTES" in analyst_login.text
        assert ">AUDIT<" not in analyst_login.text
        assert ">USERS<" not in analyst_login.text
        assert ">ROLES<" not in analyst_login.text
        assert_active_navigation(client.get("/admin/files"), "/admin/files")
        assert_active_navigation(client.get("/admin/pastes"), "/admin/pastes")
        assert client.get("/admin/audit").status_code == 403
        assert client.get("/admin/users").status_code == 403
        assert client.get("/admin/roles").status_code == 403


def test_paste_links_include_copy_controls():
    marker = 'name="csrf_token" value="'
    with TestClient(app) as client:
        page = client.get("/paste")
        csrf = page.text.split(marker, 1)[1].split('"', 1)[0]
        created = client.post(
            "/paste",
            data={
                "title": "copy-test",
                "syntax": "text",
                "content": "hello world",
                "csrf_token": csrf,
            },
            follow_redirects=True,
        )
        assert created.status_code == 200
        assert 'data-copy-target="paste-public-url"' in created.text
        assert 'data-copy-target="paste-raw-url"' in created.text
        assert "/raw" in created.text


def test_administrator_upload_protection_settings():
    marker = 'name="csrf_token" value="'
    with TestClient(app) as client:
        create_admin()
        login_page = client.get("/login")
        login_csrf = login_page.text.split(marker, 1)[1].split('"', 1)[0]
        login = client.post(
            "/login",
            data={
                "username": "tester",
                "password": "correct-horse-battery-staple",
                "csrf_token": login_csrf,
                "next": "/account",
            },
            follow_redirects=True,
        )
        assert "UPLOAD PROTECTION" in login.text
        assert 'value="infected"' in login.text

        csrf = login.text.split(marker, 1)[1].split('"', 1)[0]
        saved = client.post(
            "/account/upload-protection",
            data={
                "archive_password": "malware",
                "csrf_token": csrf,
            },
            follow_redirects=True,
        )
        assert saved.status_code == 200
        assert "Upload protection settings updated" in saved.text
        with SessionLocal() as db:
            app_settings = db.get(ApplicationSettings, 1)
            assert app_settings.protect_uploads is False
            assert app_settings.archive_password == "malware"

        # With protection disabled, newly uploaded files stay in their original form.
        home = client.get("/")
        csrf = home.text.split(marker, 1)[1].split('"', 1)[0]
        uploaded = client.post(
            "/upload",
            data={"csrf_token": csrf},
            files={"sample": ("plain.exe", b"plain-original", "application/octet-stream")},
        )
        assert uploaded.status_code == 200
        assert "Original file" in uploaded.text
        with SessionLocal() as db:
            stored = db.query(StoredFile).filter(StoredFile.original_filename == "plain.exe").first()
            assert stored.is_archived is False
            assert stored.archive_password is None
            assert stored.stored_filename.endswith(".sample")

        # Restore the default so later tests are deterministic.
        account = client.get("/account")
        csrf = account.text.split(marker, 1)[1].split('"', 1)[0]
        client.post(
            "/account/upload-protection",
            data={
                "protect_uploads": "on",
                "archive_password": "infected",
                "csrf_token": csrf,
            },
        )


def test_shared_assets_use_stable_content_versions_and_same_origin():
    with TestClient(app, root_path="/dropzone") as client:
        page = client.get("/")
        assert page.status_code == 200
        for path, mime in (("/css/mare.css", "text/css"), ("/js/dropzone.js", "javascript")):
            url = re.search(rf'["\'](/dropzone/static{re.escape(path)}\?v=[0-9a-f]{{16}})["\']', page.text)
            assert url is not None
            asset = client.get(url[1])
            assert asset.status_code == 200
            assert mime in asset.headers["content-type"]
            assert url[1].endswith(hashlib.sha256(asset.content).hexdigest()[:16])
            assert url[1] in client.get("/").text
            assert client.get(url[1], headers={"If-None-Match": asset.headers["etag"]}).status_code == 304
            if mime == "text/css":
                assert ".route-tabs a[aria-current=" in asset.text


def test_default_dotenv_location_and_override_precedence(tmp_path):
    import base64
    import shutil
    import subprocess

    checkout = tmp_path / "release"
    package = checkout / "app"
    package.mkdir(parents=True)
    (package / "__init__.py").touch()
    shutil.copyfile(Path(__file__).resolve().parents[1] / "app/config.py", package / "config.py")
    dotenv_key = base64.urlsafe_b64encode(b"d" * 32).decode()
    env_key = base64.urlsafe_b64encode(b"e" * 32).decode()
    (checkout / ".env").write_text(f"DROPZONE_FEATURE_ENCRYPTION_KEY={dotenv_key}\n")
    (tmp_path / "override.env").write_text(f"DROPZONE_FEATURE_ENCRYPTION_KEY={env_key}\n")
    env = {**os.environ, "PYTHONPATH": str(checkout)}
    env.pop("DROPZONE_ENV_FILE", None)
    env.pop("DROPZONE_FEATURE_ENCRYPTION_KEY", None)
    check = (
        "import hashlib, sys; from app.config import settings; "
        "assert hashlib.sha256(settings.feature_encryption_key.get_secret_value().encode()).hexdigest() == sys.argv[1]"
    )
    expected = lambda value: hashlib.sha256(value.encode()).hexdigest()
    for overrides, value in [
        ({}, dotenv_key),
        ({"DROPZONE_ENV_FILE": "override.env"}, env_key),
        ({"DROPZONE_FEATURE_ENCRYPTION_KEY": env_key}, env_key),
        ({"DROPZONE_FEATURE_ENCRYPTION_KEY": ""}, ""),
    ]:
        subprocess.run([sys.executable, "-c", check, expected(value)], cwd=tmp_path,
                       env={**env, **overrides}, check=True)


def test_feature_encryption_validation_distinguishes_config_failures(monkeypatch):
    from pydantic import SecretStr
    from app.config import settings
    from app.features import CredentialError, encryption_key

    for value, code in [
        (None, "encryption_key_missing"),
        (SecretStr(""), "encryption_key_empty"),
        (SecretStr("invalid-confidential-value"), "encryption_key_invalid"),
    ]:
        monkeypatch.setattr(settings, "feature_encryption_key", value)
        try:
            encryption_key()
        except CredentialError as error:
            assert error.code == code
            assert "invalid-confidential-value" not in str(error)
        else:
            raise AssertionError("Invalid encryption configuration was accepted")
