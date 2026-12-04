FEATURES = {
    "dashboard": "Dashboard",
    "files": "Files",
    "pastes": "Pastes",
    "upload": "Upload",
    "acquire": "Acquire files from VirusTotal",
    "sandbox_view": "View sandbox analyses",
    "sandbox_request": "Request sandbox analyses",
    "sandbox_cancel": "Cancel sandbox analyses",
    "sandbox_reports": "View sandbox report references",
    "sandbox_manage": "Manage sandbox provider settings",
    "api": "API",
    "audit": "Audit",
    "users": "Users",
    "roles": "Roles",
}

ALL_FEATURES = tuple(FEATURES.keys())

DEFAULT_USER_FEATURES = (
    "dashboard",
    "files",
    "pastes",
    "upload",
)

ADMINISTRATOR_ROLE = "Administrator"
USER_ROLE = "User"


def normalize_permissions(values) -> tuple[str, ...]:
    requested = set(values or ())
    return tuple(key for key in ALL_FEATURES if key in requested)


def permissions_to_string(values) -> str:
    return ",".join(normalize_permissions(values))


def permissions_from_string(value: str | None) -> set[str]:
    if not value:
        return set()
    return {item for item in value.split(",") if item in FEATURES}


def ensure_default_roles(db) -> None:
    """Create the built-in roles for a fresh DropZone database."""
    from sqlalchemy import select
    from .models import Role

    administrator = db.scalar(select(Role).where(Role.name == ADMINISTRATOR_ROLE))
    if administrator is None:
        administrator = Role(
            name=ADMINISTRATOR_ROLE,
            permissions=permissions_to_string(ALL_FEATURES),
            is_system=True,
        )
        db.add(administrator)
    else:
        administrator.permissions = permissions_to_string(ALL_FEATURES)
        administrator.is_system = True

    user_role = db.scalar(select(Role).where(Role.name == USER_ROLE))
    if user_role is None:
        db.add(Role(
            name=USER_ROLE,
            permissions=permissions_to_string(DEFAULT_USER_FEATURES),
            is_system=True,
        ))

    db.commit()
