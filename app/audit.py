from fastapi import Request
from sqlalchemy.orm import Session

from .models import AuditEvent


def client_ip(request: Request) -> str | None:
    # When NGINX is introduced, trusted proxy/header handling will be configured there.
    return request.client.host if request.client else None


def record_event(
    db: Session,
    request: Request,
    event_type: str,
    *,
    username: str | None = None,
    file_id: str | None = None,
    detail: str | None = None,
) -> None:
    event = AuditEvent(
        event_type=event_type,
        username=username,
        source_ip=client_ip(request),
        file_id=file_id,
        detail=detail,
    )
    db.add(event)
    db.commit()
