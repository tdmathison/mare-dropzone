import logging
import re
from urllib.parse import urlsplit

from fastapi.testclient import TestClient
from sqlalchemy import select

from test_acquisition import csrf, login
from test_smoke import create_admin

from app.database import SessionLocal
from app.main import app
from app.models import JoeSandboxSubmission, StoredFile


def private_link(page, element_id):
    return re.search(rf'id="{element_id}"[^>]* href="([^"]+)"', page.text)[1]


def test_anonymous_upload_details_capability_survives_restart_and_is_revoked(caplog):
    names = ("private-capability-one.txt", "private-capability-two.txt")
    urls = []
    with TestClient(app, base_url="https://testserver") as client:
        for name in names:
            response = client.post(
                "/upload", data={"csrf_token": csrf(client.get("/"))},
                files={"sample": (name, b"Harmless private file details fixture.")},
                headers={"X-Forwarded-Host": "untrusted.example"},
            )
            assert response.status_code == 200
            assert 'data-copy-target="download-url"' in response.text
            assert 'data-copy-target="file-details-url"' in response.text
            assert "Save both private links." in response.text
            assert "data-file-delete" not in response.text
            assert "data-joesandbox-open" not in response.text
            download, details = (private_link(response, field) for field in ("download-url", "file-details-url"))
            assert download.startswith("https://testserver/d/")
            assert details.startswith("https://testserver/f/")
            assert client.get(download).status_code == 200
            urls.append((download, details))

        with SessionLocal() as db:
            first = db.scalar(select(StoredFile).where(StoredFile.original_filename == names[0]))
            db.add(JoeSandboxSubmission(
                file_id=first.id, submission_id="hidden-private-analysis",
                analysis_id="", analysis_url="", system_id="vm", system_name="Hidden VM",
                username="hidden-private-actor", state="confirmed",
            ))
            db.commit()
            file_id, stored_filename = first.id, first.stored_filename

    download, details = urls[0]
    raw_token = urlsplit(details).path.removeprefix("/f/")
    with TestClient(app, base_url="https://testserver") as stranger:
        assert not stranger.cookies
        response = stranger.get(details)
        assert response.status_code == 200
        assert names[0] in response.text and names[1] not in response.text
        assert stored_filename not in response.text and file_id not in response.text
        assert "hidden-private-actor" not in response.text
        assert "hidden-private-analysis" not in response.text
        assert "data-file-delete" not in response.text and "data-joesandbox-open" not in response.text
        assert "class=\"admin-nav\"" not in response.text
        assert response.headers["cache-control"] == "no-store, private"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert "noindex" in response.headers["x-robots-tag"]
        assert not stranger.cookies
        assert private_link(response, "download-url") == download
        assert private_link(response, "file-details-url") == details
        assert stranger.get(urls[1][1]).status_code == 200
        assert stranger.get(f"/f/{raw_token}/{file_id}").status_code == 404
        assert stranger.get(f"/f/{file_id}").status_code == 404
        assert stranger.get("/f/" + "x" * 43).status_code == 404
        assert stranger.get(download.replace("/d/", "/f/")).status_code == 404
        assert stranger.get(details.replace("/f/", "/d/")).status_code == 404
        assert stranger.get("/admin", follow_redirects=False).status_code == 303
        assert stranger.get("/admin/files", follow_redirects=False).status_code == 303
        assert stranger.get(f"/admin/files/{file_id}", follow_redirects=False).status_code == 303
        assert stranger.post(f"/admin/files/{file_id}/delete", data={"csrf_token": raw_token},
                             follow_redirects=False).status_code == 303
        assert stranger.get(f"/admin/files/{file_id}/joesandbox/systems").status_code == 401
        assert stranger.get(details, headers={"Host": "testserver:443@untrusted.example"}).status_code == 400

        with caplog.at_level(logging.INFO, logger="uvicorn.access"):
            access = logging.getLogger("uvicorn.access")
            for link in (details, download):
                access.info('%s - "%s %s HTTP/%s" %d', "local", "GET", urlsplit(link).path, "1.1", 200)
        assert "[private-file-url]" in caplog.text
        assert raw_token not in caplog.text
        assert urlsplit(download).path.removeprefix("/d/") not in caplog.text

        create_admin()
        login(stranger)
        admin = stranger.get(f"/admin/files/{file_id}")
        assert "hidden-private-actor" in admin.text
        assert private_link(admin, "file-details-url") == details
        assert stranger.post(f"/admin/files/{file_id}/delete", data={"csrf_token": csrf(admin)},
                             follow_redirects=False).status_code == 303
        assert stranger.get(details).status_code == 404
        assert stranger.get(download).status_code == 404

        with SessionLocal() as db:
            legacy = db.scalar(select(StoredFile).where(StoredFile.original_filename == names[1]))
            legacy.details_token = None
            db.commit()
            legacy_id = legacy.id
        assert stranger.get(urls[1][1]).status_code == 404
        legacy_page = stranger.get(f"/admin/files/{legacy_id}")
        assert private_link(legacy_page, "download-url") == urls[1][0]
        legacy_details = private_link(legacy_page, "file-details-url")
        assert legacy_details != urls[1][1]
        assert private_link(stranger.get(f"/admin/files/{legacy_id}"), "file-details-url") == legacy_details
        stranger.cookies.clear()
        assert stranger.get(legacy_details).status_code == 200
