import hashlib
import logging
import re
import secrets
from dataclasses import replace
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .acquisition import AcquisitionOwner, acquisition_workers, enqueue, owned_job
from .audit import client_ip, record_event
from .features import (
    FEATURES as MANAGED_FEATURES,
    JOESANDBOX,
    VIRUSTOTAL,
    JoeSandboxOptions,
    FeatureState,
    feature_state,
    candidate_credential,
    remove_credential,
    settings_row,
    write_credential,
)
from .joesandbox import (
    JoeSandboxError, discover_systems, record_confirmed_submission,
    submission_analysis, submission_terms_url, submission_website, submit_sample,
)
from .ingestion import get_application_settings, register_upload
from .config import settings
from .database import SessionLocal, initialize_schema
from .models import AcquisitionJob, AcquisitionTokenOwner, ApiToken, ApplicationSettings, AuditEvent, FeatureSettings, JoeSandboxSubmission, Paste, Role, StoredFile, User, utcnow
from .middleware import SecurityHeadersMiddleware, private_file_access_log_filter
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
from .storage import (
    StoredArtifactIntegrityError, UploadTooLarge, download_filename,
    resolve_storage_file, save_upload, verified_original,
)
from .version import __version__
from .virustotal import ERRORS as ACQUISITION_ERRORS, AcquisitionError, normalize_hash, test_connection


BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
ASSET_VERSIONS = {
    path: hashlib.sha256((STATIC_DIR / path.lstrip("/")).read_bytes()).hexdigest()[:16]
    for path in ("/css/mare.css", "/js/dropzone.js")
}


def static_asset_url(request: Request, path: str) -> str:
    # Keep the ASGI root path while letting the browser use the page's origin.
    url = request.url_for("static", path=path).include_query_params(v=ASSET_VERSIONS[path])
    return f"{url.path}?{url.query}"


templates = Jinja2Templates(directory=BASE_DIR / "templates")
templates.env.globals["static_asset_url"] = static_asset_url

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
    logging.getLogger("uvicorn.access").addFilter(private_file_access_log_filter)
    settings.storage_path.mkdir(parents=True, exist_ok=True)

    if settings.database_url.startswith("sqlite:///"):
        db_path = Path(settings.database_url.removeprefix("sqlite:///"))
        db_path.parent.mkdir(parents=True, exist_ok=True)

    initialize_schema()
    with SessionLocal() as db:
        ensure_default_roles(db)
        if db.get(ApplicationSettings, 1) is None:
            db.add(ApplicationSettings(id=1, protect_uploads=True, archive_password="infected"))
            db.commit()
    async with acquisition_workers():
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

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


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
    if path == "/upload" or path.startswith("/upload/"):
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

    try:
        record = register_upload(db, saved)
        db.commit()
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
def home(request: Request, mode: str = "", db: Session = Depends(get_db)):
    user = session_user(request, db)
    if user and not user.must_change_password and not has_feature(db, user, "upload"):
        raise HTTPException(status_code=403, detail="Upload is not permitted for this role.")
    return render_upload(request, db, vt_mode=mode == VIRUSTOTAL)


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

    return upload_result(request, db, record)


ANONYMOUS_JOE_SUBMIT = "JOESANDBOX_ANONYMOUS_SUBMISSION_ATTEMPT"
ANONYMOUS_JOE_DISCOVERY = "JOESANDBOX_ANONYMOUS_SYSTEMS_REQUESTED"


def anonymous_joe_enabled(state: FeatureState) -> bool:
    return state.operational and state.options.allow_anonymous


def anonymous_joe_attempts(file_id: str):
    return select(AuditEvent.id).where(
        AuditEvent.event_type == ANONYMOUS_JOE_SUBMIT, AuditEvent.file_id == file_id,
    )


def file_action_context(
    request: Request, db: Session, user: User | None, record: StoredFile, *, private_view: bool = False,
) -> dict:
    present = resolve_storage_file(record.stored_filename).is_file()
    can_manage = bool(not private_view and user and not user.must_change_password and has_feature(db, user, "files"))
    context = {"file_present": present, "file_manage": can_manage, "joesandbox_action": False}
    if not can_manage:
        if user is None and present and record.details_token:
            joe = feature_state(db, JOESANDBOX)
            if anonymous_joe_enabled(joe) and db.scalar(anonymous_joe_attempts(record.id).limit(1)) is None:
                context.update(
                    joesandbox_action=True,
                    joesandbox_anonymous=True,
                    joesandbox_submit_url=request.url_for("anonymous_joesandbox_submit", token=record.details_token).path,
                    joesandbox_terms_url=submission_terms_url(joe.options.api_url),
                )
        return context

    joe = feature_state(db, JOESANDBOX)
    can_submit = has_feature(db, user, "joesandbox_submit")
    submissions = db.scalars(
        select(JoeSandboxSubmission).where(JoeSandboxSubmission.file_id == record.id)
        .order_by(JoeSandboxSubmission.submitted_at.desc(), JoeSandboxSubmission.id)
    )
    return {
        **context,
        "joesandbox_action": present and joe.operational and can_submit,
        "joesandbox_submit_url": request.url_for("file_joesandbox_submit", file_id=record.id).path,
        "joesandbox_terms_url": submission_terms_url(joe.options.api_url),
        "joesandbox_refresh": joe.configured and can_submit,
        "joesandbox_service": joe.options.api_url,
        "joesandbox_submissions": [
            (submission, submission_website(submission, joe.options.api_url))
            for submission in submissions
        ],
    }


def private_file_urls(request: Request, record: StoredFile) -> dict:
    return {
        "download_url": request.url_for("download_file", token=record.download_token),
        "details_url": request.url_for("private_file_detail", token=record.details_token),
    }


def issue_legacy_details_token(db: Session, record: StoredFile) -> None:
    if record.details_token is not None:
        return
    db.execute(
        update(StoredFile).where(StoredFile.id == record.id, StoredFile.details_token.is_(None))
        .values(details_token=secrets.token_urlsafe(32))
    )
    db.commit()
    db.refresh(record)


def upload_result(request: Request, db: Session, record: StoredFile, acquisition: AcquisitionJob | None = None):
    issue_legacy_details_token(db, record)
    return templates.TemplateResponse(
        request=request,
        name="upload_complete.html",
        context=template_context(
            request, db, file=record, acquisition=acquisition,
            **file_action_context(request, db, session_user(request, db), record),
            **private_file_urls(request, record),
        ),
        headers={"Cache-Control": "no-store"},
    )


def acquisition_denied(
    request: Request, db: Session, error: AcquisitionError, username: str | None = None, *,
    origin: str, file_hash: str = "",
):
    try:
        _, digest = normalize_hash(file_hash)
    except AcquisitionError:
        digest = None
    detail = f"origin={origin} source=virustotal outcome={error.code}"
    if digest:
        detail += f" hash={digest}"
    record_event(
        db, request, "ACQUISITION_DENIED", username=username,
        detail=detail,
    )


def web_acquisition_allowed(db: Session, user: User | None, state: FeatureState) -> bool:
    if user is None:
        return state.options.allow_anonymous
    return not user.must_change_password and {"upload", "acquire"} <= get_permissions(db, user)


def render_upload(request: Request, db: Session, *, vt_mode=False, status=200, **context):
    user = session_user(request, db)
    state = feature_state(db)
    allowed = web_acquisition_allowed(db, user, state)
    role = get_role(db, user)
    administrator = bool(role and role.name == ADMINISTRATOR_ROLE and not user.must_change_password)
    show_vt = (allowed and state.operational) or (administrator and state.enabled)
    if user is None and show_vt and "acquisition_session" not in request.session:
        request.session["acquisition_session"] = secrets.token_urlsafe(32)
    return templates.TemplateResponse(
        request=request, name="index.html", status_code=status,
        context=template_context(
            request, db, vt_mode=vt_mode, show_vt=show_vt, vt_operational=state.operational and allowed,
            vt_availability=state.availability, **context,
        ),
        headers={"Cache-Control": "no-store"},
    )


def web_acquisition_owner(
    request: Request, db: Session, *, submitting: bool = False, file_hash: str = "", csrf_token: str | None = None,
) -> AcquisitionOwner:
    user = session_user(request, db)
    state = feature_state(db) if submitting or user else None
    if user and web_acquisition_allowed(db, user, state):
        return AcquisitionOwner(user.id, user.username)
    if user is None:
        session_id = request.session.get("acquisition_session")
        if submitting and web_acquisition_allowed(db, None, state):
            if not session_id:
                validate_csrf(request, csrf_token)
                session_id = secrets.token_urlsafe(32)
                request.session["acquisition_session"] = session_id
        if session_id:
            return AcquisitionOwner(None, "anonymous", session_digest=hashlib.sha256(session_id.encode()).hexdigest())
    code = "permission_denied" if user else "authentication_required"
    error = AcquisitionError(code)
    if submitting:
        acquisition_denied(
            request, db, error, user.username if user else None,
            origin="web" if user else "anonymous", file_hash=file_hash,
        )
    raise HTTPException(status_code=error.status_code if submitting or user else 404, detail=error.message)


@app.post("/upload/acquisitions")
async def web_acquire(
    request: Request, file_hash: str = Form(max_length=256), csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    owner = web_acquisition_owner(request, db, submitting=True, file_hash=file_hash, csrf_token=csrf_token)
    validate_csrf(request, csrf_token)
    try:
        job = enqueue(db, owner, "virustotal", file_hash, client_ip(request))
    except AcquisitionError as error:
        acquisition_denied(
            request, db, error, owner.username,
            origin="anonymous" if owner.session_digest else "web", file_hash=file_hash,
        )
        return render_upload(request, db, vt_mode=True, status=error.status_code, acquisition_error=error.message)
    return RedirectResponse(request.url_for("web_acquisition", job_id=job.id), status_code=303)


@app.get("/upload/acquisitions/{job_id}", response_class=HTMLResponse)
def web_acquisition(job_id: str, request: Request, db: Session = Depends(get_db)):
    owner = web_acquisition_owner(request, db)
    job = owned_job(db, owner, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Acquisition job not found.")
    if job.status == "completed":
        record = db.get(StoredFile, job.file_id) if job.file_id else None
        if record is None:
            raise HTTPException(status_code=404, detail="The acquired file has been deleted.")
        return upload_result(request, db, record, acquisition=job)
    error = AcquisitionError(job.error_code).message if job.error_code else None
    return render_upload(request, db, vt_mode=True, acquisition_job=job, acquisition_error=error)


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


def private_file_for_token(db: Session, token: str) -> StoredFile:
    if not re.fullmatch(r"[a-zA-Z0-9_-]{43}", token):
        raise HTTPException(status_code=404, detail="File not found.")
    record = db.scalar(select(StoredFile).where(StoredFile.details_token == token))
    if record is None:
        raise HTTPException(status_code=404, detail="File not found.")
    return record


@app.get("/f/{token}", response_class=HTMLResponse, include_in_schema=False)
def private_file_detail(token: str, request: Request, db: Session = Depends(get_db)):
    record = private_file_for_token(db, token)
    actions = file_action_context(request, db, session_user(request, db), record, private_view=True)
    return templates.TemplateResponse(
        request=request, name="admin_file_detail.html",
        context={
            "app_name": settings.app_name,
            "current_user": None,
            "private_file_view": True,
            "file": record,
            "csrf_token": get_csrf_token(request) if actions["joesandbox_action"] else None,
            **actions,
            **private_file_urls(request, record),
        },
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


def feature_administrator(request: Request, db: Session) -> User:
    user = session_user(request, db)
    role = get_role(db, user)
    if user is None:
        raise HTTPException(status_code=401, detail="Authentication required.")
    if user.must_change_password or not role or role.name != ADMINISTRATOR_ROLE:
        raise HTTPException(status_code=403, detail="Administrator access required.")
    return user


def render_features(request: Request, db: Session, *, error: str | None = None, status: int = 200):
    features = []
    for definition in MANAGED_FEATURES.values():
        state = feature_state(db, definition.id)
        features.append({
            "definition": definition,
            "enabled": state.enabled,
            "availability": state.availability,
            "options": state.options,
            "configured": state.configured,
            "credential_source": state.credential_source,
            "credential_unavailable": state.credential_unavailable,
            "download_verified": state.credential_source == "managed" and state.connection_result == "download_verified",
            "last_probe": request.session.get("feature_probe_result" if definition.id == VIRUSTOTAL else "joesandbox_probe_result"),
        })
    return templates.TemplateResponse(
        request=request, name="feature_settings.html", status_code=status,
        context=template_context(
            request, db, features=features, feature_error=error,
            saved=request.query_params.get("saved") == "1",
        ),
        headers={"Cache-Control": "no-store"},
    )


@app.get("/account/features", response_class=HTMLResponse)
def account_features(request: Request, db: Session = Depends(get_db)):
    feature_administrator(request, db)
    return render_features(request, db)


def add_feature_audit(db: Session, request: Request, actor: str, feature_id: str, event: str, outcome: str):
    db.add(AuditEvent(
        event_type=f"FEATURE_{event}", username=actor, source_ip=client_ip(request),
        detail=f"feature={feature_id} outcome={outcome}",
    ))


@app.post("/account/features/{feature_id}")
async def save_feature(feature_id: str, request: Request, db: Session = Depends(get_db)):
    actor = feature_administrator(request, db)
    if feature_id not in MANAGED_FEATURES:
        raise HTTPException(status_code=404, detail="Feature not found.")
    async with request.form() as form:
        validate_csrf(request, form.get("csrf_token"))
        enabled = form.get("enabled") == "on"
        state = feature_state(db, feature_id)
        options = state.options
        values = options.model_dump()
        if any(key in form for key in values if not isinstance(values[key], bool)) or (
            feature_id == JOESANDBOX and "allow_anonymous" in form
        ):
            for key in values:
                if isinstance(values[key], bool):
                    values[key] = form.get(key) == "on"
                elif key in form:
                    values[key] = form.get(key)
        remove = form.get("remove_credential") == "on"
        try:
            credential = candidate_credential(form.get("credential", "")).get_secret_value()
        except ValueError:
            return render_features(request, db, error="Enter a valid API key.", status=400)

    try:
        updated = type(options).model_validate(values)
    except ValidationError:
        message = (
            "Enter an HTTPS JoeSandbox API URL ending in /api."
            if feature_id == JOESANDBOX else "Enter acquisition limits within the displayed ranges."
        )
        return render_features(request, db, error=message, status=400)
    if isinstance(updated, JoeSandboxOptions):
        if updated.api_url and updated.api_url not in settings.joesandbox_api_urls:
            return render_features(request, db, error="The JoeSandbox API URL is outside the configured outbound allowlist.", status=400)
        if updated.api_url != options.api_url and state.credential_source == "managed" and not (credential or remove):
            return render_features(request, db, error="Enter the API key for the new JoeSandbox URL.", status=400)
        if credential and not updated.api_url:
            return render_features(request, db, error="Enter the JoeSandbox API URL for this key.", status=400)
        if credential and (settings.session_secret == "CHANGE-ME-WITH-A-RANDOM-SECRET" or len(settings.session_secret) < 32):
            return render_features(request, db, error="A strong DropZone session secret is required to save the JoeSandbox API key.", status=503)
    if credential and remove:
        return render_features(request, db, error="Enter a valid API key or select removal.", status=400)

    row = settings_row(db, feature_id, enabled, updated)
    old_ref = row.credential_ref
    try:
        if credential:
            row.credential_ref = write_credential(credential, feature_id)
            event = "CREDENTIAL_REPLACED" if state.configured else "CREDENTIAL_CONFIGURED"
            add_feature_audit(db, request, actor.username, feature_id, event, "saved")
        elif remove:
            row.credential_ref = "removed"
            add_feature_audit(db, request, actor.username, feature_id, "CREDENTIAL_REMOVED", "saved")
        if state.enabled != enabled:
            add_feature_audit(db, request, actor.username, feature_id, "ENABLED" if enabled else "DISABLED", "saved")
        for option, event in state.definition.audited_toggles:
            if getattr(state.options, option) != getattr(updated, option):
                outcome = "enabled" if getattr(updated, option) else "disabled"
                add_feature_audit(db, request, actor.username, feature_id, event, outcome)
        limits = set(state.definition.limit_fields)
        if state.options.model_dump(include=limits) != updated.model_dump(include=limits):
            add_feature_audit(db, request, actor.username, feature_id, "LIMITS_CHANGED", "saved")
        if credential or remove:
            row.connection_result = None
            row.connection_checked_at = None
        add_feature_audit(db, request, actor.username, feature_id, "CONFIGURATION_CHANGED", "saved")
        db.commit()
    except Exception:
        db.rollback()
        # A failed save leaves any unreferenced file for startup cleanup.
        return render_features(request, db, error="DropZone could not save the feature settings.", status=500)
    if feature_id == JOESANDBOX:
        request.session.pop("joesandbox_probe_result", None)
    elif credential or remove:
        request.session.pop("feature_probe_result", None)
    if old_ref != row.credential_ref:
        try:
            remove_credential(old_ref)
        except OSError:
            # A subsequent startup removes unreferenced credentials.
            pass
    return RedirectResponse("/account/features?saved=1", status_code=303)


@app.post("/account/features/virustotal/test")
async def test_virustotal_connection(request: Request, db: Session = Depends(get_db)):
    actor = feature_administrator(request, db).username
    async with request.form() as form:
        validate_csrf(request, form.get("csrf_token"))
        try:
            candidate = candidate_credential(form.get("credential", ""))
        except ValueError:
            return JSONResponse(
                {"code": "invalid_credential_format", "message": "Enter a valid VirusTotal API key."},
                status_code=422, headers={"Cache-Control": "no-store"},
            )
    state = feature_state(db)
    db.rollback()
    if candidate.get_secret_value():
        source = "candidate"
        state = replace(state, credential=candidate, credential_unavailable=False)
    else:
        source = {"managed": "saved", "environment": "environment"}.get(state.credential_source, "none")
    result = "ok"
    try:
        await test_connection(state)
        message = "Connection successful. File report access verified. Download entitlement was not tested."
    except AcquisitionError as error:
        result = error.code
        message = error.message
    if source == "candidate":
        message = "Unsaved candidate key. " + message
    elif state.configured or state.credential_unavailable:
        label = "Environment API key" if state.credential_source == "environment" else "Saved API key"
        message = f"{label}. {message}"
    probe = {
        "code": result, "source": source, "message": message,
        "checked_at": utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
    add_feature_audit(db, request, actor, VIRUSTOTAL, "CONNECTION_TEST", f"{result} credential_source={source}")
    db.commit()
    request.session["feature_probe_result"] = probe
    return JSONResponse(probe, headers={"Cache-Control": "no-store"})


@app.post("/account/features/joesandbox/test")
async def test_joesandbox_connection(request: Request, db: Session = Depends(get_db)):
    actor = feature_administrator(request, db).username
    state = feature_state(db, JOESANDBOX)
    db.rollback()
    result, status = "ok", 200
    async with request.form() as form:
        validate_csrf(request, form.get("csrf_token"))
        try:
            candidate = candidate_credential(form.get("credential", "")).get_secret_value()
            options = JoeSandboxOptions(api_url=form.get("api_url", state.options.api_url))
        except ValueError:
            candidate = ""
            result, status = "invalid_configuration", 422
            message = "Enter a valid API key and HTTPS JoeSandbox API URL."

    if result == "ok":
        try:
            if not candidate and options.api_url != state.options.api_url:
                raise JoeSandboxError("candidate_key_required", "Enter the API key for the unsaved JoeSandbox URL.", 422)
            if not candidate and state.credential_unavailable:
                raise JoeSandboxError("credential_unavailable", "DropZone could not read the saved JoeSandbox API key.", 503)
            systems = await discover_systems(options.api_url, candidate or state.credential.get_secret_value())
            message = "Connection successful. " + (
                f"Available analysis systems: {len(systems)}." if systems else "The account returned no analysis systems."
            )
        except JoeSandboxError as error:
            result, status, message = error.code, error.status, str(error)
    probe = {
        "code": result,
        "message": message,
        "checked_at": utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
    add_feature_audit(db, request, actor, JOESANDBOX, "CONNECTION_TEST", result)
    db.commit()
    request.session["joesandbox_probe_result"] = probe
    return JSONResponse(probe, status_code=status, headers={"Cache-Control": "no-store"})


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


def confirmed_submission_counts(db: Session, files: list[StoredFile]) -> dict[str, int]:
    if not files:
        return {}
    counts = db.execute(
        select(JoeSandboxSubmission.file_id, func.count())
        .where(
            JoeSandboxSubmission.file_id.in_([file.id for file in files]),
            or_(
                JoeSandboxSubmission.state == "confirmed",
                # Older confirmed history recorded an analysis ID without a local state.
                JoeSandboxSubmission.state.is_(None) & (JoeSandboxSubmission.analysis_id != ""),
            ),
        )
        .group_by(JoeSandboxSubmission.file_id)
    )
    return {file_id: count for file_id, count in counts}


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
            submission_counts=confirmed_submission_counts(db, recent_files),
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
        context=template_context(
            request, db, files=records, query=clean_q,
            submission_counts=confirmed_submission_counts(db, records),
        ),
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
    issue_legacy_details_token(db, record)
    return templates.TemplateResponse(
        request=request,
        name="admin_file_detail.html",
        context=template_context(
            request,
            db,
            file=record,
            **file_action_context(request, db, user, record),
            **private_file_urls(request, record),
        ),
    )


def joesandbox_file_access(file_id: str, request: Request, db: Session):
    actor = require_feature(db, session_user(request, db), "files")
    require_feature(db, actor, "joesandbox_submit")
    record = db.get(StoredFile, file_id)
    if record is None or not resolve_storage_file(record.stored_filename).is_file():
        raise HTTPException(status_code=404, detail="Stored file not found.")
    return actor.username, record, feature_state(db, JOESANDBOX)


async def joesandbox_systems(state: FeatureState):
    if not state.enabled:
        raise JoeSandboxError("disabled", "JoeSandbox Submissions is disabled.", 503)
    if state.credential_unavailable:
        raise JoeSandboxError("credential_unavailable", "DropZone could not read the saved JoeSandbox API key.", 503)
    systems = await discover_systems(state.options.api_url, state.credential.get_secret_value())
    if not systems:
        raise JoeSandboxError("no_systems", "JoeSandbox returned no available analysis systems.", 503)
    return systems


def joesandbox_error(error: JoeSandboxError):
    return JSONResponse(
        {"code": error.code, "message": str(error)},
        status_code=error.status, headers={"Cache-Control": "no-store"},
    )


@app.get("/admin/files/{file_id}/joesandbox/systems")
async def file_joesandbox_systems(file_id: str, request: Request, db: Session = Depends(get_db)):
    _, _, state = joesandbox_file_access(file_id, request, db)
    db.rollback()
    try:
        systems = await joesandbox_systems(state)
    except JoeSandboxError as error:
        return joesandbox_error(error)
    return JSONResponse({"systems": systems}, headers={"Cache-Control": "no-store"})


@app.post("/admin/files/{file_id}/joesandbox")
async def file_joesandbox_submit(
    file_id: str, request: Request, csrf_token: str = Form(...),
    system_id: str = Form(...), confirmed: str = Form(""), terms_accepted: str = Form(""),
    terms_document: str = Form(""), db: Session = Depends(get_db),
):
    actor, record, state = joesandbox_file_access(file_id, request, db)
    return await submit_file_to_joesandbox(
        request, db, actor, record, state, csrf_token, system_id, confirmed, terms_accepted, terms_document,
    )


def anonymous_joe_access(request: Request, db: Session, token: str) -> tuple[StoredFile, FeatureState]:
    if session_user(request, db) is not None:
        raise HTTPException(status_code=403, detail="Use authenticated File Details to submit while signed in.")
    record = private_file_for_token(db, token)
    if not resolve_storage_file(record.stored_filename).is_file():
        raise HTTPException(status_code=404, detail="Stored file not found.")
    state = feature_state(db, JOESANDBOX)
    if not anonymous_joe_enabled(state):
        raise HTTPException(status_code=403, detail="Anonymous JoeSandbox access is unavailable.")
    return record, state


def reserve_anonymous_joe_request(
    request: Request, db: Session, record: StoredFile, state: FeatureState, *, submission: bool,
) -> None:
    # Serialize reservations against each other and settings changes. The
    # audit entry commits before any provider request and survives restarts.
    locked = db.execute(
        update(FeatureSettings).where(
            FeatureSettings.feature_id == JOESANDBOX, FeatureSettings.revision == state.revision,
        ).values(revision=FeatureSettings.revision)
    ).rowcount
    if locked != 1:
        raise HTTPException(status_code=409, detail="JoeSandbox settings changed. Reopen File Details.")
    if db.scalar(anonymous_joe_attempts(record.id).limit(1)) is not None:
        raise HTTPException(status_code=409, detail="This file has already used its anonymous JoeSandbox submission attempt.")

    event = ANONYMOUS_JOE_SUBMIT if submission else ANONYMOUS_JOE_DISCOVERY
    now = utcnow()
    hour = now - timedelta(hours=1)
    window = now - timedelta(days=1) if submission else hour
    counts = select(func.count()).select_from(AuditEvent).where(AuditEvent.event_type == event)
    address_count = db.scalar(counts.where(AuditEvent.created_at >= hour, AuditEvent.source_ip == client_ip(request)))
    total_count = db.scalar(counts.where(AuditEvent.created_at >= window))
    if address_count >= (2 if submission else 10) or total_count >= (5 if submission else 30):
        raise HTTPException(status_code=429, detail="Anonymous JoeSandbox request limit reached. Try again later.")
    record_event(db, request, event, username="anonymous", file_id=record.id)


@app.get("/f/{token}/joesandbox/systems", include_in_schema=False)
async def anonymous_joesandbox_systems(request: Request, token: str, db: Session = Depends(get_db)):
    record, state = anonymous_joe_access(request, db, token)
    validate_csrf(request, request.headers.get("X-CSRF-Token"))
    reserve_anonymous_joe_request(request, db, record, state, submission=False)
    try:
        systems = await joesandbox_systems(state)
    except JoeSandboxError as error:
        return joesandbox_error(error)
    return JSONResponse({"systems": systems})


@app.post("/f/{token}/joesandbox", include_in_schema=False)
async def anonymous_joesandbox_submit(
    token: str, request: Request, csrf_token: str = Form(...),
    system_id: str = Form(...), confirmed: str = Form(""), terms_accepted: str = Form(""),
    terms_document: str = Form(""), db: Session = Depends(get_db),
):
    record, state = anonymous_joe_access(request, db, token)
    return await submit_file_to_joesandbox(
        request, db, "anonymous", record, state, csrf_token, system_id, confirmed, terms_accepted, terms_document,
        anonymous=True,
    )


async def submit_file_to_joesandbox(
    request: Request, db: Session, actor: str, record: StoredFile, state: FeatureState,
    csrf_token: str, system_id: str, confirmed: str, terms_accepted: str, terms_document: str,
    *, anonymous: bool = False,
):
    file_id = record.id
    validate_csrf(request, csrf_token)
    if confirmed != "yes":
        raise HTTPException(status_code=422, detail="Confirm external disclosure before submitting.")
    terms_url = submission_terms_url(state.options.api_url)
    if terms_url and terms_accepted != "yes":
        raise HTTPException(status_code=422, detail="Accept the JoeSandbox Terms and Conditions before submitting.")
    if terms_url and terms_document != terms_url:
        raise HTTPException(status_code=422, detail="Reopen the submission dialog and review the current JoeSandbox Terms and Conditions.")
    if anonymous:
        reserve_anonymous_joe_request(request, db, record, state, submission=True)
    else:
        record_event(db, request, "JOESANDBOX_SUBMISSION_REQUESTED", username=actor, file_id=file_id)
    try:
        systems = await joesandbox_systems(state)
        selected = next((system for system in systems if system["id"] == system_id), None)
        if selected is None:
            raise JoeSandboxError("invalid_system", "Choose an available JoeSandbox analysis system.", 422)
        try:
            sample = await run_in_threadpool(verified_original, record)
        except FileNotFoundError:
            raise JoeSandboxError("missing_artifact", "Stored file not found.", 404) from None
        except (StoredArtifactIntegrityError, OSError):
            raise JoeSandboxError("artifact_integrity", "DropZone could not verify the original artifact.", 409) from None
        credential = state.credential.get_secret_value()
        with sample:
            if terms_url:
                record_event(
                    db, request, "JOESANDBOX_TERMS_ACCEPTED", username=actor,
                    file_id=file_id, detail=terms_url,
                )
            response = await submit_sample(
                state.options.api_url, credential, system_id, record.original_filename, sample,
                terms_accepted=terms_url is not None and terms_accepted == "yes",
            )
        submission = record_confirmed_submission(
            db, response, file_id=file_id, system_id=system_id, system_name=selected["name"],
            username=actor, api_url=state.options.api_url, credential=credential,
        )
    except JoeSandboxError as error:
        record_event(db, request, "JOESANDBOX_SUBMISSION_FAILED", username=actor, file_id=file_id, detail=error.code)
        if anonymous and error.code == "submission_rejected":
            return joesandbox_error(JoeSandboxError(error.code, "JoeSandbox rejected the submission.", error.status))
        return joesandbox_error(error)

    submission_id = submission.submission_id
    try:
        # The confirmation audit and submission metadata commit together.
        record_event(
            db, request, "JOESANDBOX_SUBMISSION_CONFIRMED", username=actor,
            file_id=file_id, detail=f"submission_id={submission_id}",
        )
    except SQLAlchemyError:
        db.rollback()
        return joesandbox_error(JoeSandboxError(
            "submission_not_saved",
            f"JoeSandbox accepted submission {submission_id}, but DropZone could not save its history. Verify it in JoeSandbox before retrying.",
            500,
        ))
    return JSONResponse(
        {"submission_id": submission_id, "message": "JoeSandbox accepted the submission. Analysis is pending."},
        status_code=201, headers={"Cache-Control": "no-store"},
    )


@app.post("/admin/files/{file_id}/joesandbox/{record_id}/refresh")
async def refresh_joesandbox_submission(
    file_id: str, record_id: str, request: Request, csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    actor = require_feature(db, session_user(request, db), "files")
    require_feature(db, actor, "joesandbox_submit")
    validate_csrf(request, csrf_token)
    submission = db.get(JoeSandboxSubmission, record_id)
    if submission is None or submission.file_id != file_id or not submission.submission_id:
        raise HTTPException(status_code=404, detail="JoeSandbox submission not found.")
    state = feature_state(db, JOESANDBOX)
    if submission.service_url != state.options.api_url:
        return joesandbox_error(JoeSandboxError(
            "service_changed", "The submission belongs to a different JoeSandbox configuration.", 409,
        ))
    if submission.analysis_url:
        return RedirectResponse(f"/admin/files/{quote(file_id)}", status_code=303)

    submission_id, system_id, prior_webid = submission.submission_id, submission.system_id, submission.analysis_id
    db.rollback()
    try:
        webid, link = await submission_analysis(
            state.options.api_url, state.credential.get_secret_value(), submission_id, system_id,
        )
    except JoeSandboxError as error:
        return joesandbox_error(error)
    if webid and (not prior_webid or webid == prior_webid):
        try:
            db.execute(update(JoeSandboxSubmission).where(
                JoeSandboxSubmission.id == record_id, JoeSandboxSubmission.analysis_url == "",
                JoeSandboxSubmission.analysis_id.in_(("", webid)),
            ).values(analysis_id=webid, analysis_url=link))
            db.commit()
        except SQLAlchemyError:
            db.rollback()
            return joesandbox_error(JoeSandboxError(
                "metadata_not_saved", "DropZone could not save the analysis metadata.", 500,
            ))
    return RedirectResponse(f"/admin/files/{quote(file_id)}", status_code=303)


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
            vt_operational=feature_state(db).operational,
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
    if "files:acquire" in clean_scopes:
        require_feature(db, user, "acquire")

    raw_token, token_hash, token_prefix = generate_api_token()
    token = ApiToken(
        label=clean_label,
        token_hash=token_hash,
        token_prefix=token_prefix,
        scopes=",".join(clean_scopes),
        created_by=user.username,
    )
    db.add(token)
    if "files:acquire" in clean_scopes:
        db.flush()
        db.add(AcquisitionTokenOwner(token_id=token.id, user_id=user.id))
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
            vt_operational=feature_state(db).operational,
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
        from datetime import datetime, timedelta, timezone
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


class AcquisitionRequest(BaseModel):
    provider: str = Field(max_length=32)
    file_hash: str = Field(max_length=256)


def api_acquisition_owner(request: Request, db: Session, authorization: str | None) -> AcquisitionOwner:
    try:
        token = require_api_scope(db, authorization, "files:acquire")
    except HTTPException as exc:
        error = AcquisitionError("authentication_required" if exc.status_code == 401 else "permission_denied")
        if request.method == "POST":
            acquisition_denied(request, db, error, origin="api")
        raise HTTPException(
            status_code=exc.status_code, detail={"code": error.code, "message": error.message}, headers=exc.headers,
        ) from None
    binding = db.get(AcquisitionTokenOwner, token.id)
    user = db.get(User, binding.user_id) if binding else None
    if not user or not user.is_active or user.must_change_password or not has_feature(db, user, "acquire"):
        error = AcquisitionError("permission_denied")
        if request.method == "POST":
            acquisition_denied(request, db, error, token.created_by, origin="api")
        raise HTTPException(status_code=403, detail={"code": error.code, "message": error.message})
    return AcquisitionOwner(user.id, user.username, token.id)


def api_acquisition_dict(request: Request, db: Session, job: AcquisitionJob) -> dict:
    result = {
        "id": job.id,
        "provider": job.provider,
        "requested_hash": job.requested_hash,
        "hash_type": job.hash_type,
        "status": job.status,
        "created_at": job.created_at,
        "finished_at": job.finished_at,
        "status_url": str(request.url_for("api_acquisition", job_id=job.id)),
        "error": None,
        "file": None,
    }
    if job.error_code:
        result["error"] = {"code": job.error_code, "message": AcquisitionError(job.error_code).message}
    if job.status == "completed":
        record = db.get(StoredFile, job.file_id) if job.file_id else None
        if record:
            file = api_file_dict(record)
            del file["public_download_path"], file["archive_password"]
            file["download_url"] = str(request.url_for("api_download_file", identifier=record.id))
            result["file"] = file
        else:
            result["error"] = {"code": "file_deleted", "message": "The acquired file has been deleted."}
    return result


@app.post("/api/v1/files/acquire", status_code=202)
async def api_acquire(
    data: AcquisitionRequest, request: Request, response: Response,
    authorization: str | None = Header(None), db: Session = Depends(get_db),
):
    owner = api_acquisition_owner(request, db, authorization)
    try:
        job = enqueue(db, owner, data.provider, data.file_hash, client_ip(request))
    except AcquisitionError as error:
        acquisition_denied(request, db, error, owner.username, origin="api", file_hash=data.file_hash)
        raise HTTPException(
            status_code=error.status_code, detail={"code": error.code, "message": error.message},
        ) from None
    result = api_acquisition_dict(request, db, job)
    response.headers["Location"] = result["status_url"]
    response.headers["Cache-Control"] = "no-store"
    return result


@app.get("/api/v1/files/acquisitions/{job_id}")
def api_acquisition(
    job_id: str, request: Request, response: Response,
    authorization: str | None = Header(None), db: Session = Depends(get_db),
):
    owner = api_acquisition_owner(request, db, authorization)
    job = owned_job(db, owner, job_id)
    if job is None:
        raise HTTPException(
            status_code=404, detail={"code": "job_not_found", "message": "Acquisition job not found."},
        )
    response.headers["Cache-Control"] = "no-store"
    return api_acquisition_dict(request, db, job)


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
