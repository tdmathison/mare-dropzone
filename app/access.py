from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from .models import Role, User
from .rbac import ADMINISTRATOR_ROLE, ALL_FEATURES


def get_role(db: Session, user: User | None) -> Role | None:
    if user is None or user.role_id is None:
        return None
    return db.get(Role, user.role_id)


def get_permissions(db: Session, user: User | None) -> set[str]:
    role = get_role(db, user)
    if role is None:
        return set()
    if role.name == ADMINISTRATOR_ROLE:
        return set(ALL_FEATURES)
    return role.permission_set


def has_feature(db: Session, user: User | None, feature: str) -> bool:
    return feature in get_permissions(db, user)


def require_feature(db: Session, user: User | None, feature: str) -> User:
    if user is None:
        raise HTTPException(status_code=401, detail="Authentication required.")
    if user.must_change_password:
        raise HTTPException(status_code=403, detail="Password change required.")
    if not has_feature(db, user, feature):
        raise HTTPException(status_code=403, detail=f"Access to {feature} is not permitted for this role.")
    return user


def default_landing_path(db: Session, user: User) -> str:
    permissions = get_permissions(db, user)
    for feature, path in (
        ("dashboard", "/admin"),
        ("files", "/admin/files"),
        ("pastes", "/admin/pastes"),
        ("upload", "/"),
        ("api", "/admin/api"),
        ("audit", "/admin/audit"),
        ("users", "/admin/users"),
        ("roles", "/admin/roles"),
    ):
        if feature in permissions:
            return path
    return "/account"
