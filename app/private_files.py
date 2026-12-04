"""File-scoped capabilities carried in URL fragments and redeemed in POST bodies."""
import hashlib
import hmac
import re
import secrets

from fastapi import Request
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .audit import client_ip
from .config import settings
from .models import AuditEvent, PrivateFileShare

PRIVATE_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Robots-Tag": "noindex, nofollow",
}
TOKEN_PATTERN = re.compile(r"([0-9a-f-]{36})\.([0-9a-f]{64})")


def private_link(request: Request, share: PrivateFileShare) -> str:
    digest = hmac.new(
        settings.session_secret.encode(),
        f"private-file:v1:{share.file_id}:{share.nonce}".encode(),
        hashlib.sha256,
    ).hexdigest()
    return str(request.url_for("private_file_entry").replace(fragment=f"{share.file_id}.{digest}"))


def grant_share(request: Request, share: PrivateFileShare) -> None:
    # Include a derived grant, never the nonce or bearer link, in the signed session.
    grants = request.session.get("private_files", {})
    grants.pop(share.file_id, None)
    grants[share.file_id] = _session_grant(share)
    request.session["private_files"] = dict(list(grants.items())[-8:])


def _session_grant(share: PrivateFileShare) -> str:
    return hmac.new(settings.session_secret.encode(), f"private-session:{share.file_id}:{share.nonce}".encode(),
                    hashlib.sha256).hexdigest()


def share_for_upload(db: Session, request: Request, file_id: str, username: str | None) -> PrivateFileShare:
    share = db.get(PrivateFileShare, file_id)
    if share is None:
        share = PrivateFileShare(file_id=file_id, nonce=secrets.token_hex(32))
        db.add(share)
        db.add(AuditEvent(event_type="PRIVATE_FILE_LINK_CREATED", username=username,
                          source_ip=client_ip(request), file_id=file_id))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            share = db.get(PrivateFileShare, file_id)
            if share is None:
                raise
    if not share.revoked:
        grant_share(request, share)
    return share


def redeem_share(db: Session, request: Request, token: str) -> PrivateFileShare | None:
    match = TOKEN_PATTERN.fullmatch(token)
    if match is None:
        return None
    share = db.get(PrivateFileShare, match[1])
    if not share or share.revoked or not hmac.compare_digest(private_link(request, share).rsplit("#", 1)[1], token):
        return None
    grant_share(request, share)
    return share


def authorized_share(db: Session, request: Request, file_id: str) -> PrivateFileShare | None:
    grant = request.session.get("private_files", {}).get(file_id)
    if not grant:
        return None
    share = db.get(PrivateFileShare, file_id)
    if share and not share.revoked and hmac.compare_digest(grant, _session_grant(share)):
        return share
    return None
