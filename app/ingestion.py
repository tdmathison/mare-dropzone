from sqlalchemy.orm import Session

from .models import ApplicationSettings, StoredFile
from .storage import StoredUpload


def get_application_settings(db: Session) -> ApplicationSettings:
    app_settings = db.get(ApplicationSettings, 1)
    if app_settings is None:
        app_settings = ApplicationSettings(id=1, protect_uploads=True, archive_password="infected")
        db.add(app_settings)
        db.commit()
        db.refresh(app_settings)
    return app_settings


def register_upload(db: Session, saved: StoredUpload) -> StoredFile:
    record = StoredFile(
        original_filename=saved.original_filename,
        stored_filename=saved.stored_filename,
        content_type=saved.content_type,
        size=saved.size,
        md5=saved.md5,
        sha1=saved.sha1,
        sha256=saved.sha256,
        download_token=saved.download_token,
        is_archived=saved.is_archived,
        archive_password=saved.archive_password,
    )
    db.add(record)
    db.flush()
    return record
