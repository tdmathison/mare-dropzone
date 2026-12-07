import logging
import re

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response


class PrivateFileAccessLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        # Uvicorn formats access records with the request target as argument 3.
        if isinstance(record.args, tuple) and len(record.args) == 5:
            target = record.args[2]
            if isinstance(target, str) and re.search(r"(?:^|/)(?:d|f)/", target.split("?", 1)[0]):
                args = list(record.args)
                args[2] = "/[private-file-url]"
                record.args = tuple(args)
        return True


private_file_access_log_filter = PrivateFileAccessLogFilter()


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        # TrustedHostMiddleware checks the hostname. Validate the entire
        # authority before using it to build private links.
        if not re.fullmatch(r"(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:]+\])(?::[0-9]{1,5})?", request.headers.get("host", "")):
            return PlainTextResponse("Invalid host header.", status_code=400)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "base-uri 'none'; "
            "frame-ancestors 'none'; "
            "form-action 'self'; "
            "img-src 'self' data:; "
            "style-src 'self'; "
            "script-src 'self'",
        )
        path = request.scope["path"].removeprefix(request.scope.get("root_path", ""))
        if path.startswith(("/d/", "/f/")):
            response.headers["X-Robots-Tag"] = "noindex, nofollow, noarchive"
            response.headers["Cache-Control"] = "no-store, private"
        if request.url.path.startswith(("/admin", "/login")):
            response.headers.setdefault("Cache-Control", "no-store")
        return response
