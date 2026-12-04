import hashlib
import secrets
from datetime import datetime, timezone

from fastapi import HTTPException, Request, status
from pwdlib import PasswordHash
from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import ApiToken, User


password_hasher = PasswordHash.recommended()


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return password_hasher.verify(password, password_hash)


TEMP_PASSWORD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"


def generate_temporary_password(length: int = 12) -> str:
    if length < 12:
        raise ValueError("Temporary passwords must be at least 12 characters.")
    return "".join(secrets.choice(TEMP_PASSWORD_ALPHABET) for _ in range(length))


def authenticate_user(db: Session, username: str, password: str) -> User | None:
    user = db.scalar(select(User).where(User.username == username))

    # Keep a valid Argon2 verification operation for failed usernames too.
    if user is None:
        dummy_hash = password_hasher.hash("dropzone-dummy-password")
        password_hasher.verify(password, dummy_hash)
        return None

    if not user.is_active or not verify_password(password, user.password_hash):
        return None

    return user


def get_csrf_token(request: Request) -> str:
    token = request.session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["csrf_token"] = token
    return token


def validate_csrf(request: Request, supplied_token: str | None) -> None:
    expected = request.session.get("csrf_token")
    if not expected or not supplied_token or not secrets.compare_digest(expected, supplied_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid CSRF token.",
        )


API_SCOPES = {
    "sandbox:request": "Create local sandbox analysis requests",
    "sandbox:read": "Read sandbox providers and analyses",
    "sandbox:reports": "View sandbox report references",
    "files:read": "List, inspect, and download stored files",
    "files:write": "Upload new files",
    "files:acquire": "Request VirusTotal acquisitions and view their results",
    "files:delete": "Delete stored files",
    "pastes:read": "List, inspect, and retrieve pastes",
    "pastes:write": "Create new pastes",
    "pastes:delete": "Delete pastes",
}

def generate_api_token() -> tuple[str, str, str]:
    raw = "dz_" + secrets.token_urlsafe(36)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    prefix = raw[:15]
    return raw, digest, prefix


def authenticate_api_token(db: Session, raw_token: str) -> ApiToken | None:
    digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    token = db.scalar(select(ApiToken).where(ApiToken.token_hash == digest))
    if token is None or token.revoked_at is not None:
        return None
    token.last_used_at = datetime.now(timezone.utc)
    db.commit()
    return token


def require_api_scope(db: Session, authorization: str | None, scope: str) -> ApiToken:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    raw_token = authorization[7:].strip()
    token = authenticate_api_token(db, raw_token)
    if token is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked API token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if scope not in token.scope_set:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Token does not have required scope: {scope}",
        )
    return token
