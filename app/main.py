import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .audit import record_event
from .config import settings
from .database import Base, SessionLocal, engine
from .models import ApiToken, ApplicationSettings, AuditEvent, Paste, Role, StoredFile, User
from .middleware import SecurityHeadersMiddleware
from .access import default_landing_path, get_permissions, get_role, has_feature, require_feature
from .rbac import (
    ADMINISTRATOR_ROLE,
    FEATURES,
    USER_ROLE,
    ensure_default_roles,
    permissions_to_string,
)
from .security import (
    API_SCOPES,
    authenticate_user,
    generate_api_token,
    generate_temporary_password,
    get_csrf_token,
    hash_password,
    require_api_scope,
    validate_csrf,
    verify_password,
)
from .storage import UploadTooLarge, download_filename, resolve_storage_file, save_upload
from .version import __version__


BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=BASE_DIR / "templates")

PASTE_SYNTAXES = (
    "text",
    "json",
    "xml",
    "yaml",
    "python",
    "powershell",
    "bash",
    "javascript",
    "c",
    "cpp",
    "assembly",
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.validate_runtime()
    settings.storage_path.mkdir(parents=True, exist_ok=True)

    if settings.database_url.startswith("sqlite:///"):
        db_path = Path(settings.database_url.removeprefix("sqlite:///"))
        db_path.parent.mkdir(parents=True, exist_ok=True)

    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        ensure_default_roles(db)
        if db.get(ApplicationSettings, 1) is None:
            db.add(ApplicationSettings(id=1, protect_uploads=True, archive_password="infected"))
            db.commit()
    yield


app = FastAPI(
    title=settings.app_name,
    version=__version__,
    lifespan=lifespan,
    docs_url="/docs" if settings.enable_docs else None,
    redoc_url=None,
    openapi_url="/openapi.json" if settings.enable_docs else None,
)

app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_host_list)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.session_secret,
    session_cookie="dropzone_session",
    max_age=settings.session_max_age,
    same_site="lax",
    https_only=settings.session_https_only,
)

app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_application_settings(db: Session) -> ApplicationSettings:
    app_settings = db.get(ApplicationSettings, 1)
    if app_settings is None:
        app_settings = ApplicationSettings(id=1, protect_uploads=True, archive_password="infected")
        db.add(app_settings)
        db.commit()
        db.refresh(app_settings)
    return app_settings


def session_user(request: Request, db: Session) -> User | None:
    user_id = request.session.get("user_id")
    if not user_id:
        return None

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        request.session.clear()
        return None

    return user


def forced_password_redirect(user: User, request: Request) -> RedirectResponse | None:
    if user.must_change_password and request.url.path != "/account":
        return RedirectResponse("/account?forced=1", status_code=303)
    return None


def require_admin_user(request: Request, db: Session) -> User:
    # Backward-compatible helper name: user administration is now permission-based.
    return require_feature(db, session_user(request, db), "users")


def active_navigation(request: Request) -> str:
    # FastAPI supplies the matched route pattern without query parameters.
    path = request.scope["route"].path
    if path == "/upload":
        return "/"
    if path.startswith("/admin/"):
        return "/".join(path.split("/", 3)[:3])
    return "/" + path.split("/", 2)[1]


def template_context(request: Request, db: Session, **kwargs):
    current_user = session_user(request, db)
    current_role = get_role(db, current_user)
    return {
        "app_name": settings.app_name,
        "current_user": current_user,
        "current_role": current_role,
        "current_permissions": get_permissions(db, current_user),
        "active_navigation": active_navigation(request),
        "csrf_token": get_csrf_token(request),
        **kwargs,
    }


async def persist_upload(
    request: Request,
    upload: UploadFile,
    db: Session,
    username: str | None = None,
) -> StoredFile:
    app_settings = get_application_settings(db)
    try:
        saved = await save_upload(
            upload,
            protect_with_password=app_settings.protect_uploads,
            archive_password=app_settings.archive_password,
        )
    except UploadTooLarge as exc:
        max_gib = settings.max_upload_bytes / (1024**3)
        raise HTTPException(
            status_code=413,
            detail=f"Upload exceeds configured {max_gib:g} GiB limit.",
        ) from exc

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

    try:
        db.add(record)
        db.commit()
        db.refresh(record)
    except Exception:
        resolve_storage_file(saved.stored_filename).unlink(missing_ok=True)
        db.rollback()
        raise

    record_event(
        db,
        request,
        "UPLOAD",
        username=username,
        file_id=record.id,
        detail=record.original_filename,
    )
    return record


def create_paste_record(
    request: Request,
    db: Session,
    *,
    title: str,
    syntax: str,
    content: str,
    username: str | None,
) -> Paste:
    title = title.strip()[:255] or "Untitled"
    syntax = syntax.strip().lower()
    if syntax not in PASTE_SYNTAXES:
        raise HTTPException(status_code=400, detail="Unsupported paste syntax.")

    size = len(content.encode("utf-8"))
    if not content:
        raise HTTPException(status_code=400, detail="Paste content cannot be empty.")
    if size > settings.max_paste_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Paste exceeds configured {settings.max_paste_bytes} byte limit.",
        )

    paste = Paste(
        title=title,
        syntax=syntax,
        content=content,
        size=size,
        public_token=secrets.token_urlsafe(32),
        created_by=username,
    )
    db.add(paste)
    db.commit()
    db.refresh(paste)

    record_event(
        db,
        request,
        "PASTE_CREATE",
        username=username,
        detail=f"{paste.title} token={paste.public_token}",
    )
    return paste


@app.get("/", response_class=HTMLResponse)
def home(request: Request, db: Session = Depends(get_db)):
    user = session_user(request, db)
    if user and not user.must_change_password and not has_feature(db, user, "upload"):
        raise HTTPException(status_code=403, detail="Upload is not permitted for this role.")
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context=template_context(request, db),
    )


@app.post("/upload", response_class=HTMLResponse)
async def web_upload(
    request: Request,
    sample: UploadFile = File(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    validate_csrf(request, csrf_token)
    user = session_user(request, db)
    if user:
        require_feature(db, user, "upload")
    record = await persist_upload(
        request,
        sample,
        db,
        username=user.username if user else None,
    )

    return templates.TemplateResponse(
        request=request,
        name="upload_complete.html",
        context=template_context(
            request,
            db,
            file=record,
            download_url=request.url_for("download_file", token=record.download_token),
        ),
    )


@app.get("/d/{token}", name="download_file")
def download_file(token: str, request: Request, db: Session = Depends(get_db)):
    record = db.scalar(select(StoredFile).where(StoredFile.download_token == token))
    if record is None:
        raise HTTPException(status_code=404, detail="File not found.")

    path = resolve_storage_file(record.stored_filename)
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Stored file is missing.")

    user = session_user(request, db)
    record_event(
        db,
        request,
        "DOWNLOAD",
        username=user.username if user else None,
        file_id=record.id,
        detail="tokenized download",
    )

    return FileResponse(
        path=path,
        media_type="application/octet-stream",
        filename=download_filename(record.original_filename, record.is_archived),
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
    )


@app.get("/paste", response_class=HTMLResponse)
def paste_form(request: Request, db: Session = Depends(get_db)):
    user = session_user(request, db)
    if user and not user.must_change_password and not has_feature(db, user, "pastes"):
        raise HTTPException(status_code=403, detail="Pastes are not permitted for this role.")
    return templates.TemplateResponse(
        request=request,
        name="paste_create.html",
        context=template_context(
            request,
            db,
            syntaxes=PASTE_SYNTAXES,
            max_paste_bytes=settings.max_paste_bytes,
        ),
    )


@app.post("/paste", response_class=HTMLResponse)
def create_paste(
    request: Request,
    title: str = Form(""),
    syntax: str = Form("text"),
    content: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    validate_csrf(request, csrf_token)
    user = session_user(request, db)
    if user:
        require_feature(db, user, "pastes")
    paste = create_paste_record(
        request,
        db,
        title=title,
        syntax=syntax,
        content=content,
        username=user.username if user else None,
    )
    return RedirectResponse(f"/p/{paste.public_token}", status_code=303)


@app.get("/p/{token}", response_class=HTMLResponse, name="view_paste")
def view_paste(token: str, request: Request, db: Session = Depends(get_db)):
    paste = db.scalar(select(Paste).where(Paste.public_token == token))
    if paste is None:
        raise HTTPException(status_code=404, detail="Paste not found.")

    user = session_user(request, db)
    record_event(
        db,
        request,
        "PASTE_VIEW",
        username=user.username if user else None,
        detail=f"{paste.title} token={paste.public_token}",
    )

    return templates.TemplateResponse(
        request=request,
        name="paste_view.html",
        context=template_context(
            request,
            db,
            paste=paste,
            public_url=request.url_for("view_paste", token=paste.public_token),
            raw_url=request.url_for("raw_paste", token=paste.public_token),
        ),
        headers={"Cache-Control": "no-store"},
    )


@app.get("/p/{token}/raw", response_class=PlainTextResponse, name="raw_paste")
def raw_paste(token: str, request: Request, db: Session = Depends(get_db)):
    paste = db.scalar(select(Paste).where(Paste.public_token == token))
    if paste is None:
        raise HTTPException(status_code=404, detail="Paste not found.")

    user = session_user(request, db)
    record_event(
        db,
        request,
        "PASTE_RAW",
        username=user.username if user else None,
        detail=f"{paste.title} token={paste.public_token}",
    )

    return PlainTextResponse(
        paste.content,
        media_type="text/plain; charset=utf-8",
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
    )


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request, next: str = "/admin", db: Session = Depends(get_db)):
    if session_user(request, db):
        return RedirectResponse("/admin", status_code=303)
    if not next.startswith("/") or next.startswith("//"):
        next = "/admin"
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context=template_context(request, db, next_path=next, error=None),
    )


@app.post("/login", response_class=HTMLResponse)
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(...),
    next: str = Form("/admin"),
    db: Session = Depends(get_db),
):
    validate_csrf(request, csrf_token)
    if not next.startswith("/") or next.startswith("//"):
        next = "/admin"

    user = authenticate_user(db, username.strip(), password)
    if user is None:
        record_event(db, request, "LOGIN_FAILED", username=username.strip()[:128] or None)
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context=template_context(
                request, db, next_path=next, error="Invalid username or password."
            ),
            status_code=401,
        )

    user.last_login_at = datetime.now(timezone.utc)
    db.commit()

    request.session.clear()
    request.session["user_id"] = user.id
    get_csrf_token(request)
    record_event(db, request, "LOGIN", username=user.username)
    if user.must_change_password:
        return RedirectResponse("/account?forced=1", status_code=303)
    if next == "/admin" and not has_feature(db, user, "dashboard"):
        next = default_landing_path(db, user)
    return RedirectResponse(next, status_code=303)


@app.post("/logout")
def logout(
    request: Request,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    validate_csrf(request, csrf_token)
    user = session_user(request, db)
    if user:
        record_event(db, request, "LOGOUT", username=user.username)
    request.session.clear()
    return RedirectResponse("/", status_code=303)


@app.get("/account", response_class=HTMLResponse)
def account_settings(
    request: Request,
    forced: int = 0,
    db: Session = Depends(get_db),
):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse("/login?next=/account", status_code=303)
    return templates.TemplateResponse(
        request=request,
        name="account_settings.html",
        context=template_context(
            request,
            db,
            forced=bool(forced or user.must_change_password),
            error=None,
            success=request.query_params.get("changed") == "1",
            site_settings_saved=request.query_params.get("site_saved") == "1",
            is_administrator=(get_role(db, user) is not None and get_role(db, user).name == ADMINISTRATOR_ROLE),
            application_settings=get_application_settings(db),
        ),
    )


@app.post("/account/password", response_class=HTMLResponse)
def account_change_password(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse("/login?next=/account", status_code=303)
    validate_csrf(request, csrf_token)

    error = None
    if not verify_password(current_password, user.password_hash):
        error = "Current password is incorrect."
    elif len(new_password) < 12:
        error = "New password must be at least 12 characters."
    elif new_password != confirm_password:
        error = "New passwords do not match."
    elif new_password == current_password:
        error = "New password must be different from the current password."

    if error:
        return templates.TemplateResponse(
            request=request,
            name="account_settings.html",
            context=template_context(
                request,
                db,
                forced=user.must_change_password,
                error=error,
                success=False,
                site_settings_saved=False,
                is_administrator=(get_role(db, user) is not None and get_role(db, user).name == ADMINISTRATOR_ROLE),
                application_settings=get_application_settings(db),
            ),
            status_code=400,
        )

    user.password_hash = hash_password(new_password)
    user.must_change_password = False
    db.commit()
    record_event(db, request, "PASSWORD_CHANGE", username=user.username)
    return RedirectResponse("/account?changed=1", status_code=303)


@app.post("/account/upload-protection")
def account_update_upload_protection(
    request: Request,
    archive_password: str = Form(...),
    protect_uploads: str | None = Form(None),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse("/login?next=/account", status_code=303)
    if user.must_change_password:
        return RedirectResponse("/account?forced=1", status_code=303)
    validate_csrf(request, csrf_token)

    role = get_role(db, user)
    if role is None or role.name != ADMINISTRATOR_ROLE:
        raise HTTPException(status_code=403, detail="Only Administrator role members may change upload protection settings.")

    enabled = protect_uploads == "on"
    clean_password = archive_password.strip()
    if enabled and not clean_password:
        raise HTTPException(status_code=400, detail="Archive password cannot be empty while upload protection is enabled.")
    if len(clean_password) > 255:
        raise HTTPException(status_code=400, detail="Archive password must be 255 characters or fewer.")

    app_settings = get_application_settings(db)
    app_settings.protect_uploads = enabled
    if clean_password:
        app_settings.archive_password = clean_password
    db.commit()
    record_event(
        db, request, "UPLOAD_PROTECTION_SETTINGS", username=user.username,
        detail=f"enabled={enabled}",
    )
    return RedirectResponse("/account?site_saved=1", status_code=303)


@app.get("/admin/users", response_class=HTMLResponse)
def admin_users(request: Request, db: Session = Depends(get_db)):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse("/login?next=/admin/users", status_code=303)
    redirect = forced_password_redirect(user, request)
    if redirect:
        return redirect
    actor = require_feature(db, user, "users")

    users = db.scalars(select(User).order_by(User.username.asc())).all()
    roles = db.scalars(select(Role).order_by(Role.name.asc())).all()
    return templates.TemplateResponse(
        request=request,
        name="admin_users.html",
        context=template_context(
            request,
            db,
            users=users,
            roles=roles,
            roles_by_id={role.id: role for role in roles},
            actor_permissions=get_permissions(db, actor),
            temporary_password=None,
            temporary_username=None,
            action=None,
        ),
    )


def render_users_with_temporary_password(
    request: Request,
    db: Session,
    *,
    temporary_password: str,
    temporary_username: str,
    action: str,
):
    users = db.scalars(select(User).order_by(User.username.asc())).all()
    roles = db.scalars(select(Role).order_by(Role.name.asc())).all()
    actor = session_user(request, db)
    return templates.TemplateResponse(
        request=request,
        name="admin_users.html",
        context=template_context(
            request,
            db,
            users=users,
            roles=roles,
            roles_by_id={role.id: role for role in roles},
            actor_permissions=get_permissions(db, actor),
            temporary_password=temporary_password,
            temporary_username=temporary_username,
            action=action,
        ),
        headers={"Cache-Control": "no-store"},
    )


def role_allowed_for_actor(db: Session, actor: User, role: Role) -> bool:
    return role.permission_set.issubset(get_permissions(db, actor))


@app.post("/admin/users")
def admin_create_user(
    request: Request,
    username: str = Form(...),
    role_id: int = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    actor = require_admin_user(request, db)
    validate_csrf(request, csrf_token)
    clean_username = username.strip()[:128]
    if not clean_username:
        raise HTTPException(status_code=400, detail="Username is required.")
    if db.scalar(select(User).where(User.username == clean_username)):
        raise HTTPException(status_code=409, detail="Username already exists.")

    role = db.get(Role, role_id)
    if role is None:
        raise HTTPException(status_code=400, detail="Selected role does not exist.")
    if not role_allowed_for_actor(db, actor, role):
        raise HTTPException(status_code=403, detail="You cannot assign a role with permissions you do not have.")

    temporary_password = generate_temporary_password()
    new_user = User(
        username=clean_username,
        password_hash=hash_password(temporary_password),
        role_id=role.id,
        is_active=True,
        must_change_password=True,
    )
    db.add(new_user)
    db.commit()
    record_event(
        db,
        request,
        "USER_CREATE",
        username=actor.username,
        detail=f"{clean_username} role={role.name}",
    )
    return render_users_with_temporary_password(
        request,
        db,
        temporary_password=temporary_password,
        temporary_username=clean_username,
        action="created",
    )


@app.post("/admin/users/{user_id}/role")
def admin_change_user_role(
    user_id: int,
    request: Request,
    role_id: int = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    actor = require_admin_user(request, db)
    validate_csrf(request, csrf_token)
    target = db.get(User, user_id)
    role = db.get(Role, role_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found.")
    if role is None:
        raise HTTPException(status_code=400, detail="Selected role does not exist.")
    if target.id == actor.id:
        raise HTTPException(status_code=400, detail="You cannot change your own role.")
    if not role_allowed_for_actor(db, actor, role):
        raise HTTPException(status_code=403, detail="You cannot assign a role with permissions you do not have.")

    old_role = get_role(db, target)
    target.role_id = role.id
    db.commit()
    record_event(
        db,
        request,
        "USER_ROLE_CHANGE",
        username=actor.username,
        detail=f"{target.username}: {old_role.name if old_role else 'none'} -> {role.name}",
    )
    return RedirectResponse("/admin/users", status_code=303)


@app.post("/admin/users/{user_id}/toggle")
def admin_toggle_user(
    user_id: int,
    request: Request,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    actor = require_admin_user(request, db)
    validate_csrf(request, csrf_token)
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found.")
    if target.id == actor.id and target.is_active:
        raise HTTPException(status_code=400, detail="You cannot disable your own account.")
    target.is_active = not target.is_active
    db.commit()
    record_event(
        db,
        request,
        "USER_ENABLE" if target.is_active else "USER_DISABLE",
        username=actor.username,
        detail=target.username,
    )
    return RedirectResponse("/admin/users", status_code=303)


@app.post("/admin/users/{user_id}/reset-password")
def admin_reset_user_password(
    user_id: int,
    request: Request,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    actor = require_admin_user(request, db)
    validate_csrf(request, csrf_token)
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found.")

    temporary_password = generate_temporary_password()
    target.password_hash = hash_password(temporary_password)
    target.must_change_password = True
    db.commit()
    record_event(db, request, "USER_PASSWORD_RESET", username=actor.username, detail=target.username)
    return render_users_with_temporary_password(
        request,
        db,
        temporary_password=temporary_password,
        temporary_username=target.username,
        action="reset",
    )


@app.post("/admin/users/{user_id}/delete")
def admin_delete_user(
    user_id: int,
    request: Request,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    actor = require_admin_user(request, db)
    validate_csrf(request, csrf_token)
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found.")
    if target.id == actor.id:
        raise HTTPException(status_code=400, detail="You cannot delete your own account.")
    target_username = target.username
    db.delete(target)
    db.commit()
    record_event(db, request, "USER_DELETE", username=actor.username, detail=target_username)
    return RedirectResponse("/admin/users", status_code=303)


@app.get("/admin/roles", response_class=HTMLResponse)
def admin_roles(request: Request, db: Session = Depends(get_db)):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse("/login?next=/admin/roles", status_code=303)
    redirect = forced_password_redirect(user, request)
    if redirect:
        return redirect
    actor = require_feature(db, user, "roles")
    roles = db.scalars(select(Role).order_by(Role.name.asc())).all()
    role_counts = dict(
        db.execute(
            select(User.role_id, func.count()).group_by(User.role_id)
        ).all()
    )
    return templates.TemplateResponse(
        request=request,
        name="admin_roles.html",
        context=template_context(
            request,
            db,
            roles=roles,
            features=FEATURES,
            role_counts=role_counts,
            actor_permissions=get_permissions(db, actor),
        ),
    )


@app.post("/admin/roles")
def admin_create_role(
    request: Request,
    name: str = Form(...),
    permissions: list[str] = Form([]),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    actor = require_feature(db, session_user(request, db), "roles")
    validate_csrf(request, csrf_token)
    clean_name = name.strip()[:128]
    if not clean_name:
        raise HTTPException(status_code=400, detail="Role name is required.")
    if db.scalar(select(Role).where(func.lower(Role.name) == clean_name.lower())):
        raise HTTPException(status_code=409, detail="Role name already exists.")
    requested = {item for item in permissions if item in FEATURES}
    if not requested.issubset(get_permissions(db, actor)):
        raise HTTPException(status_code=403, detail="You cannot grant permissions you do not have.")
    role = Role(
        name=clean_name,
        permissions=permissions_to_string(requested),
        is_system=False,
    )
    db.add(role)
    db.commit()
    record_event(db, request, "ROLE_CREATE", username=actor.username, detail=clean_name)
    return RedirectResponse("/admin/roles", status_code=303)


@app.post("/admin/roles/{role_id}/update")
def admin_update_role(
    role_id: int,
    request: Request,
    name: str = Form(...),
    permissions: list[str] = Form([]),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    actor = require_feature(db, session_user(request, db), "roles")
    validate_csrf(request, csrf_token)
    role = db.get(Role, role_id)
    if role is None:
        raise HTTPException(status_code=404, detail="Role not found.")
    if role.name == ADMINISTRATOR_ROLE:
        raise HTTPException(status_code=400, detail="The Administrator role is protected and cannot be modified.")
    if not role.permission_set.issubset(get_permissions(db, actor)):
        raise HTTPException(status_code=403, detail="You cannot modify a role with permissions you do not have.")

    clean_name = name.strip()[:128]
    if not clean_name:
        raise HTTPException(status_code=400, detail="Role name is required.")
    if role.is_system:
        clean_name = role.name
    duplicate = db.scalar(
        select(Role).where(func.lower(Role.name) == clean_name.lower(), Role.id != role.id)
    )
    if duplicate:
        raise HTTPException(status_code=409, detail="Role name already exists.")

    requested = {item for item in permissions if item in FEATURES}
    if not requested.issubset(get_permissions(db, actor)):
        raise HTTPException(status_code=403, detail="You cannot grant permissions you do not have.")
    role.name = clean_name
    role.permissions = permissions_to_string(requested)
    db.commit()
    record_event(db, request, "ROLE_UPDATE", username=actor.username, detail=role.name)
    return RedirectResponse("/admin/roles", status_code=303)


@app.post("/admin/roles/{role_id}/delete")
def admin_delete_role(
    role_id: int,
    request: Request,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    actor = require_feature(db, session_user(request, db), "roles")
    validate_csrf(request, csrf_token)
    role = db.get(Role, role_id)
    if role is None:
        raise HTTPException(status_code=404, detail="Role not found.")
    if role.is_system:
        raise HTTPException(status_code=400, detail="Built-in roles cannot be deleted.")
    if not role.permission_set.issubset(get_permissions(db, actor)):
        raise HTTPException(status_code=403, detail="You cannot delete a role with permissions you do not have.")
    assigned = db.scalar(select(func.count()).select_from(User).where(User.role_id == role.id)) or 0
    if assigned:
        raise HTTPException(status_code=409, detail="Role is assigned to users and cannot be deleted.")
    role_name = role.name
    db.delete(role)
    db.commit()
    record_event(db, request, "ROLE_DELETE", username=actor.username, detail=role_name)
    return RedirectResponse("/admin/roles", status_code=303)


@app.get("/admin", response_class=HTMLResponse)
def admin_dashboard(request: Request, db: Session = Depends(get_db)):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse("/login?next=/admin", status_code=303)
    redirect = forced_password_redirect(user, request)
    if redirect:
        return redirect
    require_feature(db, user, "dashboard")

    permissions = get_permissions(db, user)
    file_count = (db.scalar(select(func.count()).select_from(StoredFile)) or 0) if "files" in permissions else 0
    paste_count = (db.scalar(select(func.count()).select_from(Paste)) or 0) if "pastes" in permissions else 0
    total_bytes = (db.scalar(select(func.coalesce(func.sum(StoredFile.size), 0))) or 0) if "files" in permissions else 0
    audit_count = (db.scalar(select(func.count()).select_from(AuditEvent)) or 0) if "audit" in permissions else 0
    recent_files = (db.scalars(
        select(StoredFile).order_by(StoredFile.uploaded_at.desc()).limit(8)
    ).all() if "files" in permissions else [])
    recent_pastes = (db.scalars(
        select(Paste).order_by(Paste.created_at.desc()).limit(8)
    ).all() if "pastes" in permissions else [])

    return templates.TemplateResponse(
        request=request,
        name="admin_dashboard.html",
        context=template_context(
            request,
            db,
            file_count=file_count,
            paste_count=paste_count,
            total_bytes=total_bytes,
            audit_count=audit_count,
            recent_files=recent_files,
            recent_pastes=recent_pastes,
        ),
    )


@app.get("/admin/files", response_class=HTMLResponse)
def admin_files(request: Request, q: str = "", db: Session = Depends(get_db)):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse("/login?next=/admin/files", status_code=303)
    redirect = forced_password_redirect(user, request)
    if redirect:
        return redirect
    require_feature(db, user, "files")

    stmt = select(StoredFile).order_by(StoredFile.uploaded_at.desc())
    clean_q = q.strip()
    if clean_q:
        pattern = f"%{clean_q}%"
        stmt = stmt.where(
            or_(
                StoredFile.original_filename.ilike(pattern),
                StoredFile.id.ilike(pattern),
                StoredFile.md5.ilike(pattern),
                StoredFile.sha1.ilike(pattern),
                StoredFile.sha256.ilike(pattern),
            )
        )
    records = db.scalars(stmt.limit(500)).all()
    return templates.TemplateResponse(
        request=request,
        name="admin_files.html",
        context=template_context(request, db, files=records, query=clean_q),
    )


@app.get("/admin/files/{file_id}", response_class=HTMLResponse)
def admin_file_detail(file_id: str, request: Request, db: Session = Depends(get_db)):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse(
            f"/login?next=/admin/files/{quote(file_id)}", status_code=303
        )
    redirect = forced_password_redirect(user, request)
    if redirect:
        return redirect
    require_feature(db, user, "files")

    record = db.get(StoredFile, file_id)
    if record is None:
        raise HTTPException(status_code=404, detail="File not found.")
    path = resolve_storage_file(record.stored_filename)
    return templates.TemplateResponse(
        request=request,
        name="admin_file_detail.html",
        context=template_context(
            request,
            db,
            file=record,
            file_present=path.is_file(),
            download_url=request.url_for("download_file", token=record.download_token),
        ),
    )


@app.get("/admin/files/{file_id}/download")
def admin_file_download(file_id: str, request: Request, db: Session = Depends(get_db)):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse(
            f"/login?next=/admin/files/{quote(file_id)}", status_code=303
        )
    redirect = forced_password_redirect(user, request)
    if redirect:
        return redirect
    require_feature(db, user, "files")

    record = db.get(StoredFile, file_id)
    if record is None:
        raise HTTPException(status_code=404, detail="File not found.")
    path = resolve_storage_file(record.stored_filename)
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Stored file is missing.")

    record_event(
        db, request, "DOWNLOAD", username=user.username, file_id=record.id,
        detail="admin download"
    )
    return FileResponse(
        path=path,
        media_type="application/octet-stream",
        filename=download_filename(record.original_filename, record.is_archived),
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
    )


@app.post("/admin/files/{file_id}/delete")
def admin_file_delete(
    file_id: str,
    request: Request,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse("/login?next=/admin/files", status_code=303)
    redirect = forced_password_redirect(user, request)
    if redirect:
        return redirect
    require_feature(db, user, "files")
    validate_csrf(request, csrf_token)

    record = db.get(StoredFile, file_id)
    if record is None:
        raise HTTPException(status_code=404, detail="File not found.")

    filename = record.original_filename
    stored_path = resolve_storage_file(record.stored_filename)
    record_event(
        db,
        request,
        "DELETE",
        username=user.username,
        file_id=record.id,
        detail=f"{record.original_filename} sha256={record.sha256}",
    )
    stored_path.unlink(missing_ok=True)
    db.delete(record)
    db.commit()
    return RedirectResponse(f"/admin/files?deleted={quote(filename)}", status_code=303)


@app.get("/admin/pastes", response_class=HTMLResponse)
def admin_pastes(request: Request, q: str = "", db: Session = Depends(get_db)):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse("/login?next=/admin/pastes", status_code=303)
    redirect = forced_password_redirect(user, request)
    if redirect:
        return redirect
    require_feature(db, user, "pastes")

    stmt = select(Paste).order_by(Paste.created_at.desc())
    clean_q = q.strip()
    if clean_q:
        pattern = f"%{clean_q}%"
        stmt = stmt.where(
            or_(
                Paste.title.ilike(pattern),
                Paste.syntax.ilike(pattern),
                Paste.created_by.ilike(pattern),
                Paste.public_token.ilike(pattern),
                Paste.content.ilike(pattern),
            )
        )
    pastes = db.scalars(stmt.limit(500)).all()
    return templates.TemplateResponse(
        request=request,
        name="admin_pastes.html",
        context=template_context(request, db, pastes=pastes, query=clean_q),
    )


@app.get("/admin/pastes/{paste_id}", response_class=HTMLResponse)
def admin_paste_detail(paste_id: str, request: Request, db: Session = Depends(get_db)):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse(
            f"/login?next=/admin/pastes/{quote(paste_id)}", status_code=303
        )
    redirect = forced_password_redirect(user, request)
    if redirect:
        return redirect
    require_feature(db, user, "pastes")

    paste = db.get(Paste, paste_id)
    if paste is None:
        raise HTTPException(status_code=404, detail="Paste not found.")
    return templates.TemplateResponse(
        request=request,
        name="admin_paste_detail.html",
        context=template_context(
            request,
            db,
            paste=paste,
            public_url=request.url_for("view_paste", token=paste.public_token),
            raw_url=request.url_for("raw_paste", token=paste.public_token),
        ),
    )


@app.post("/admin/pastes/{paste_id}/delete")
def admin_paste_delete(
    paste_id: str,
    request: Request,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse("/login?next=/admin/pastes", status_code=303)
    redirect = forced_password_redirect(user, request)
    if redirect:
        return redirect
    require_feature(db, user, "pastes")
    validate_csrf(request, csrf_token)

    paste = db.get(Paste, paste_id)
    if paste is None:
        raise HTTPException(status_code=404, detail="Paste not found.")

    title = paste.title
    record_event(
        db,
        request,
        "PASTE_DELETE",
        username=user.username,
        detail=f"{paste.title} token={paste.public_token}",
    )
    db.delete(paste)
    db.commit()
    return RedirectResponse(f"/admin/pastes?deleted={quote(title)}", status_code=303)


@app.get("/admin/audit", response_class=HTMLResponse)
def admin_audit(request: Request, db: Session = Depends(get_db)):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse("/login?next=/admin/audit", status_code=303)
    redirect = forced_password_redirect(user, request)
    if redirect:
        return redirect
    require_feature(db, user, "audit")

    events = db.scalars(
        select(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(500)
    ).all()
    return templates.TemplateResponse(
        request=request,
        name="admin_audit.html",
        context=template_context(request, db, events=events),
    )


@app.get("/admin/api", response_class=HTMLResponse)
def admin_api(request: Request, db: Session = Depends(get_db)):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse("/login?next=/admin/api", status_code=303)
    redirect = forced_password_redirect(user, request)
    if redirect:
        return redirect
    require_feature(db, user, "api")

    tokens = db.scalars(
        select(ApiToken).order_by(ApiToken.created_at.desc()).limit(250)
    ).all()
    return templates.TemplateResponse(
        request=request,
        name="admin_api.html",
        context=template_context(
            request,
            db,
            tokens=tokens,
            api_scopes=API_SCOPES,
            new_token=None,
        ),
    )


@app.post("/admin/api/tokens", response_class=HTMLResponse)
def admin_api_create_token(
    request: Request,
    label: str = Form(...),
    scopes: list[str] = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse("/login?next=/admin/api", status_code=303)
    redirect = forced_password_redirect(user, request)
    if redirect:
        return redirect
    require_feature(db, user, "api")
    validate_csrf(request, csrf_token)

    clean_label = label.strip()[:128]
    if not clean_label:
        raise HTTPException(status_code=400, detail="Token label is required.")

    clean_scopes = sorted(set(scopes))
    invalid = [scope for scope in clean_scopes if scope not in API_SCOPES]
    if invalid or not clean_scopes:
        raise HTTPException(status_code=400, detail="Select one or more valid API scopes.")

    raw_token, token_hash, token_prefix = generate_api_token()
    token = ApiToken(
        label=clean_label,
        token_hash=token_hash,
        token_prefix=token_prefix,
        scopes=",".join(clean_scopes),
        created_by=user.username,
    )
    db.add(token)
    db.commit()
    db.refresh(token)
    record_event(
        db,
        request,
        "API_TOKEN_CREATE",
        username=user.username,
        detail=f"{token.label} prefix={token.token_prefix} scopes={token.scopes}",
    )

    tokens = db.scalars(
        select(ApiToken).order_by(ApiToken.created_at.desc()).limit(250)
    ).all()
    return templates.TemplateResponse(
        request=request,
        name="admin_api.html",
        context=template_context(
            request,
            db,
            tokens=tokens,
            api_scopes=API_SCOPES,
            new_token=raw_token,
        ),
    )


@app.post("/admin/api/tokens/{token_id}/revoke")
def admin_api_revoke_token(
    token_id: str,
    request: Request,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    user = session_user(request, db)
    if user is None:
        return RedirectResponse("/login?next=/admin/api", status_code=303)
    redirect = forced_password_redirect(user, request)
    if redirect:
        return redirect
    require_feature(db, user, "api")
    validate_csrf(request, csrf_token)

    token = db.get(ApiToken, token_id)
    if token is None:
        raise HTTPException(status_code=404, detail="API token not found.")
    if token.revoked_at is None:
        from datetime import datetime, timezone
        token.revoked_at = datetime.now(timezone.utc)
        db.commit()
        record_event(
            db,
            request,
            "API_TOKEN_REVOKE",
            username=user.username,
            detail=f"{token.label} prefix={token.token_prefix}",
        )
    return RedirectResponse("/admin/api", status_code=303)


def api_file_dict(record: StoredFile) -> dict:
    return {
        "id": record.id,
        "original_filename": record.original_filename,
        "content_type": record.content_type,
        "size": record.size,
        "md5": record.md5,
        "sha1": record.sha1,
        "sha256": record.sha256,
        "is_archived": record.is_archived,
        "archive_password": record.archive_password,
        "uploaded_at": record.uploaded_at,
        "download_path": f"/api/v1/files/{record.id}/download",
        "public_download_path": f"/d/{record.download_token}",
    }


def api_paste_dict(paste: Paste) -> dict:
    return {
        "id": paste.id,
        "title": paste.title,
        "syntax": paste.syntax,
        "size": paste.size,
        "created_by": paste.created_by,
        "created_at": paste.created_at,
        "view_path": f"/p/{paste.public_token}",
        "raw_path": f"/p/{paste.public_token}/raw",
    }


def find_file(db: Session, identifier: str) -> StoredFile | None:
    record = db.get(StoredFile, identifier)
    if record is not None:
        return record
    clean = identifier.strip().lower()
    if len(clean) == 32:
        return db.scalar(select(StoredFile).where(StoredFile.md5 == clean))
    if len(clean) == 40:
        return db.scalar(select(StoredFile).where(StoredFile.sha1 == clean))
    if len(clean) == 64:
        return db.scalar(select(StoredFile).where(StoredFile.sha256 == clean))
    return None


@app.get("/api/v1/health")
def health():
    return {"status": "ok", "service": settings.app_name, "version": __version__}


@app.post("/api/v1/files", status_code=201)
async def api_upload_file(
    request: Request,
    sample: UploadFile = File(...),
    authorization: str | None = Header(None),
    db: Session = Depends(get_db),
):
    token = require_api_scope(db, authorization, "files:write")
    record = await persist_upload(request, sample, db, username=f"api:{token.label}")
    return api_file_dict(record)


@app.get("/api/v1/files")
def api_list_files(
    request: Request,
    q: str = "",
    limit: int = 100,
    authorization: str | None = Header(None),
    db: Session = Depends(get_db),
):
    token = require_api_scope(db, authorization, "files:read")
    limit = max(1, min(limit, 500))
    stmt = select(StoredFile).order_by(StoredFile.uploaded_at.desc())
    clean_q = q.strip()
    if clean_q:
        pattern = f"%{clean_q}%"
        stmt = stmt.where(
            or_(
                StoredFile.original_filename.ilike(pattern),
                StoredFile.id.ilike(pattern),
                StoredFile.md5.ilike(pattern),
                StoredFile.sha1.ilike(pattern),
                StoredFile.sha256.ilike(pattern),
            )
        )
    records = db.scalars(stmt.limit(limit)).all()
    record_event(db, request, "API_FILES_LIST", username=f"api:{token.label}", detail=f"q={clean_q!r} count={len(records)}")
    return {"count": len(records), "files": [api_file_dict(record) for record in records]}


@app.get("/api/v1/files/{identifier}")
def api_get_file(
    identifier: str,
    request: Request,
    authorization: str | None = Header(None),
    db: Session = Depends(get_db),
):
    token = require_api_scope(db, authorization, "files:read")
    record = find_file(db, identifier)
    if record is None:
        raise HTTPException(status_code=404, detail="File not found.")
    record_event(db, request, "API_FILE_INFO", username=f"api:{token.label}", file_id=record.id)
    return api_file_dict(record)


@app.get("/api/v1/files/{identifier}/download")
def api_download_file(
    identifier: str,
    request: Request,
    authorization: str | None = Header(None),
    db: Session = Depends(get_db),
):
    token = require_api_scope(db, authorization, "files:read")
    record = find_file(db, identifier)
    if record is None:
        raise HTTPException(status_code=404, detail="File not found.")
    path = resolve_storage_file(record.stored_filename)
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Stored file is missing.")
    record_event(db, request, "API_DOWNLOAD", username=f"api:{token.label}", file_id=record.id, detail=record.original_filename)
    return FileResponse(
        path=path,
        media_type="application/octet-stream",
        filename=download_filename(record.original_filename, record.is_archived),
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
    )


@app.delete("/api/v1/files/{identifier}")
def api_delete_file(
    identifier: str,
    request: Request,
    authorization: str | None = Header(None),
    db: Session = Depends(get_db),
):
    token = require_api_scope(db, authorization, "files:delete")
    record = find_file(db, identifier)
    if record is None:
        raise HTTPException(status_code=404, detail="File not found.")
    info = api_file_dict(record)
    record_event(db, request, "API_DELETE", username=f"api:{token.label}", file_id=record.id, detail=f"{record.original_filename} sha256={record.sha256}")
    resolve_storage_file(record.stored_filename).unlink(missing_ok=True)
    db.delete(record)
    db.commit()
    return {"deleted": True, "file": info}


@app.post("/api/v1/pastes", status_code=201)
def api_create_paste(
    request: Request,
    payload: dict,
    authorization: str | None = Header(None),
    db: Session = Depends(get_db),
):
    token = require_api_scope(db, authorization, "pastes:write")
    paste = create_paste_record(
        request,
        db,
        title=str(payload.get("title", "")),
        syntax=str(payload.get("syntax", "text")),
        content=str(payload.get("content", "")),
        username=f"api:{token.label}",
    )
    return api_paste_dict(paste)


@app.get("/api/v1/pastes")
def api_list_pastes(
    request: Request,
    q: str = "",
    limit: int = 100,
    authorization: str | None = Header(None),
    db: Session = Depends(get_db),
):
    token = require_api_scope(db, authorization, "pastes:read")
    limit = max(1, min(limit, 500))
    stmt = select(Paste).order_by(Paste.created_at.desc())
    clean_q = q.strip()
    if clean_q:
        pattern = f"%{clean_q}%"
        stmt = stmt.where(or_(Paste.title.ilike(pattern), Paste.syntax.ilike(pattern), Paste.created_by.ilike(pattern), Paste.content.ilike(pattern)))
    pastes = db.scalars(stmt.limit(limit)).all()
    record_event(db, request, "API_PASTES_LIST", username=f"api:{token.label}", detail=f"q={clean_q!r} count={len(pastes)}")
    return {"count": len(pastes), "pastes": [api_paste_dict(paste) for paste in pastes]}


@app.get("/api/v1/pastes/{paste_id}")
def api_get_paste(
    paste_id: str,
    request: Request,
    authorization: str | None = Header(None),
    db: Session = Depends(get_db),
):
    token = require_api_scope(db, authorization, "pastes:read")
    paste = db.get(Paste, paste_id)
    if paste is None:
        raise HTTPException(status_code=404, detail="Paste not found.")
    result = api_paste_dict(paste)
    result["content"] = paste.content
    record_event(db, request, "API_PASTE_INFO", username=f"api:{token.label}", detail=f"{paste.title} id={paste.id}")
    return result


@app.get("/api/v1/pastes/{paste_id}/raw", response_class=PlainTextResponse)
def api_raw_paste(
    paste_id: str,
    request: Request,
    authorization: str | None = Header(None),
    db: Session = Depends(get_db),
):
    token = require_api_scope(db, authorization, "pastes:read")
    paste = db.get(Paste, paste_id)
    if paste is None:
        raise HTTPException(status_code=404, detail="Paste not found.")
    record_event(db, request, "API_PASTE_RAW", username=f"api:{token.label}", detail=f"{paste.title} id={paste.id}")
    return PlainTextResponse(paste.content, media_type="text/plain; charset=utf-8", headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})


@app.delete("/api/v1/pastes/{paste_id}")
def api_delete_paste(
    paste_id: str,
    request: Request,
    authorization: str | None = Header(None),
    db: Session = Depends(get_db),
):
    token = require_api_scope(db, authorization, "pastes:delete")
    paste = db.get(Paste, paste_id)
    if paste is None:
        raise HTTPException(status_code=404, detail="Paste not found.")
    result = api_paste_dict(paste)
    record_event(db, request, "API_PASTE_DELETE", username=f"api:{token.label}", detail=f"{paste.title} id={paste.id}")
    db.delete(paste)
    db.commit()
    return {"deleted": True, "paste": result}
