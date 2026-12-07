from __future__ import annotations

import hashlib
import os
import secrets
import zipfile
import zlib
from tempfile import TemporaryFile
from typing import TYPE_CHECKING, BinaryIO
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from fastapi import UploadFile
from starlette.concurrency import run_in_threadpool

from .config import settings

if TYPE_CHECKING:
    from .models import StoredFile


@dataclass(slots=True)
class StoredUpload:
    original_filename: str
    stored_filename: str
    content_type: str | None
    size: int
    md5: str
    sha1: str
    sha256: str
    download_token: str
    is_archived: bool
    archive_password: str | None


class UploadTooLarge(Exception):
    pass


class UploadHashMismatch(Exception):
    pass


class StoredArtifactIntegrityError(Exception):
    pass


def _safe_archive_member(filename: str | None) -> str:
    # Treat both POSIX and Windows separators as path separators and retain only
    # the final component. Never allow a client filename to create paths inside
    # the archive.
    cleaned = (filename or "unnamed").replace("\\", "/").split("/")[-1].strip()
    if cleaned in {"", ".", ".."}:
        return "unnamed"
    return cleaned.replace("\x00", "")[:1024] or "unnamed"


def _create_encrypted_zip(source: Path, destination: Path, member_name: str, password: str) -> None:
    # Imported lazily so basic application tooling can still import modules
    # before dependencies are installed. Production installs pyzipper from
    # requirements.txt.
    import pyzipper

    with pyzipper.AESZipFile(
        destination,
        mode="w",
        compression=pyzipper.ZIP_DEFLATED,
    ) as archive:
        archive.setpassword(password.encode("utf-8"))
        archive.setencryption(pyzipper.WZ_AES, nbits=256)
        archive.write(source, arcname=member_name)


async def save_upload(
    upload: UploadFile,
    *,
    protect_with_password: bool,
    archive_password: str,
    expected_hashes: dict[str, str] | None = None,
    max_bytes: int | None = None,
    upload_id: str | None = None,
) -> StoredUpload:
    settings.storage_path.mkdir(parents=True, exist_ok=True)

    upload_id = upload_id or uuid4().hex
    limit = settings.max_upload_bytes if max_bytes is None else min(max_bytes, settings.max_upload_bytes)
    incoming = settings.storage_path / f".{upload_id}.incoming"
    stored_filename = f"{upload_id}.zip" if protect_with_password else f"{upload_id}.sample"
    destination = settings.storage_path / stored_filename

    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    sha256 = hashlib.sha256()
    total = 0

    try:
        # Hash and spool the exact uploaded bytes first. These are the hashes
        # recorded in DropZone even when the final stored object is an archive.
        with open(incoming, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as output:
            while chunk := await upload.read(settings.upload_chunk_bytes):
                total += len(chunk)
                if total > limit:
                    raise UploadTooLarge

                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
                output.write(chunk)

        hashes = {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}
        if expected_hashes and any(hashes[kind] != digest for kind, digest in expected_hashes.items()):
            raise UploadHashMismatch

        if protect_with_password:
            if not archive_password:
                raise ValueError("Archive password cannot be empty when upload protection is enabled.")
            await run_in_threadpool(
                _create_encrypted_zip,
                incoming,
                destination,
                _safe_archive_member(upload.filename),
                archive_password,
            )
            incoming.unlink(missing_ok=True)
        else:
            incoming.replace(destination)

    except BaseException:
        incoming.unlink(missing_ok=True)
        destination.unlink(missing_ok=True)
        raise
    finally:
        await upload.close()

    return StoredUpload(
        original_filename=upload.filename or "unnamed",
        stored_filename=stored_filename,
        content_type=upload.content_type,
        size=total,
        md5=hashes["md5"],
        sha1=hashes["sha1"],
        sha256=hashes["sha256"],
        download_token=secrets.token_urlsafe(32),
        is_archived=protect_with_password,
        archive_password=archive_password if protect_with_password else None,
    )


def resolve_storage_file(stored_filename: str) -> Path:
    # stored_filename is application-generated, never a client path.
    return settings.storage_path / stored_filename


def download_filename(original_filename: str, is_archived: bool) -> str:
    return f"{original_filename}.zip" if is_archived else original_filename


def verified_original(record: StoredUpload | StoredFile) -> BinaryIO:
    """Return a private, verified snapshot of the uploaded bytes."""
    import pyzipper

    snapshot = TemporaryFile(mode="w+b")
    path = resolve_storage_file(record.stored_filename)
    digest = hashlib.sha256()
    size = 0

    def copy(source: BinaryIO) -> None:
        nonlocal size
        while chunk := source.read(settings.upload_chunk_bytes):
            size += len(chunk)
            if size > record.size:
                raise StoredArtifactIntegrityError
            digest.update(chunk)
            snapshot.write(chunk)

    invalid_archive_errors = (
        zipfile.BadZipFile, getattr(pyzipper, "BadZipFile", zipfile.BadZipFile),
        RuntimeError, ValueError, EOFError, zlib.error,
    )
    try:
        with path.open("rb") as stored:
            if record.is_archived:
                if not record.archive_password:
                    raise StoredArtifactIntegrityError
                with pyzipper.AESZipFile(stored) as archive:
                    member = _safe_archive_member(record.original_filename)
                    if archive.namelist() != [member] or archive.getinfo(member).file_size != record.size:
                        raise StoredArtifactIntegrityError
                    with archive.open(member, pwd=record.archive_password.encode("utf-8")) as original:
                        copy(original)
            else:
                copy(stored)
        if size != record.size or digest.hexdigest() != record.sha256:
            raise StoredArtifactIntegrityError
        snapshot.seek(0)
        return snapshot
    except invalid_archive_errors as error:
        snapshot.close()
        raise StoredArtifactIntegrityError from error
    except BaseException:
        snapshot.close()
        raise
