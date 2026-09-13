import argparse
import sys
from pathlib import Path

from sqlalchemy import select

from .config import settings
from .database import Base, SessionLocal, engine
from .models import Role, User
from .security import generate_temporary_password, hash_password
from .rbac import ADMINISTRATOR_ROLE, ensure_default_roles


def create_user(username: str | None = None) -> int:
    if settings.database_url.startswith("sqlite:///"):
        db_path = Path(settings.database_url.removeprefix("sqlite:///"))
        db_path.parent.mkdir(parents=True, exist_ok=True)

    Base.metadata.create_all(bind=engine)
    with SessionLocal() as setup_db:
        ensure_default_roles(setup_db)

    username = (username or input("Username: ")).strip()
    if not username:
        print("Username cannot be empty.", file=sys.stderr)
        return 2

    with SessionLocal() as db:
        existing = db.scalar(select(User).where(User.username == username))
        if existing:
            print(f"User '{username}' already exists.", file=sys.stderr)
            return 2

        administrator_role = db.scalar(select(Role).where(Role.name == ADMINISTRATOR_ROLE))
        if administrator_role is None:
            print("Administrator role was not initialized.", file=sys.stderr)
            return 2

        temporary_password = generate_temporary_password()
        user = User(
            username=username,
            password_hash=hash_password(temporary_password),
            role_id=administrator_role.id,
            is_active=True,
            must_change_password=True,
        )
        db.add(user)
        db.commit()

    print(f"Created MARE administrator: {username}")
    print(f"Temporary password: {temporary_password}")
    print("The user will be required to change this password at first login.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="MARE DropZone administration")
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create-user", help="Create a local MARE administrator")
    create.add_argument("--username")

    args = parser.parse_args()

    if args.command == "create-user":
        return create_user(args.username)

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
