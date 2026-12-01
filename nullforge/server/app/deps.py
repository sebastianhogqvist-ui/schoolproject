"""FastAPI dependencies: settings, DB session, auth, rate limiting, client IP."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.config import Settings, get_settings
from app.db import DbSession
from app.errors import AppError, ErrorCode
from app.interservice import decode_service_token
from app.models import Admin
from app.ratelimit import limiter
from app.repositories import admins as admin_repo
from app.repositories import licenses as license_repo
from app.repositories import sessions as session_repo
from app.services import auth as auth_svc
from app.services import license as license_svc
from app.services.license import SessionContext

__all__ = [
    "Settings",
    "admin_api_rate_limit",
    "admin_dep",
    "admin_login_rate_limit",
    "admin_service_dep",
    "auth_rate_limit",
    "bearer_scheme",
    "client_dep",
    "client_ip",
    "client_user_agent",
    "integrity_rate_limit",
    "iso",
    "keyauth_rate_limit",
    "security_event_rate_limit",
    "service_dep",
    "settings_dep",
    "unix",
    "wire",
]


def settings_dep() -> Settings:
    """Cached settings accessor usable as a FastAPI dependency."""
    result = get_settings()
    return result


_settings_dep = Depends(settings_dep)


def get_settings_from_request(
    request: Request,
) -> Settings | None:
    """Extract settings from the request app state if available."""
    has_app = hasattr(request, "app")
    has_state = False
    if has_app:
        has_state = hasattr(request.app, "state")
    settings = None
    if has_app and has_state:
        settings = request.app.state.settings
    return settings


def check_trust_forwarded(
    settings: Settings | None,
) -> bool:
    """Return whether the settings trust X-Forwarded-For."""
    trusted = False
    if settings is not None:
        trusted = bool(settings.TRUST_X_FORWARDED_FOR)
    return trusted


def extract_forwarded_ip(
    request: Request,
) -> str | None:
    """Extract the first forwarded IP from the request headers."""
    forwarded = request.headers.get("x-forwarded-for")
    candidate = None
    if forwarded:
        parts = forwarded.split(",")
        first = parts[0]
        stripped = first.strip()
        if stripped:
            candidate = stripped
    return candidate


def fallback_to_client_host(
    request: Request,
) -> str:
    """Fall back to the request client host or dash."""
    client = request.client
    host = "-"
    if client is not None:
        host = client.host
    return host


def client_ip(request: Request) -> str:
    """Best-effort client IP. Only honors X-Forwarded-For when trusted."""
    settings = get_settings_from_request(request)
    trusted = check_trust_forwarded(settings)
    if trusted:
        candidate = extract_forwarded_ip(request)
        if candidate is not None:
            return candidate
    host = fallback_to_client_host(request)
    return host


def client_user_agent(request: Request) -> str:
    """The User-Agent header value, defaulting to an empty string."""
    header = request.headers.get("user-agent")
    result = header or ""
    return result


bearer_scheme = HTTPBearer(auto_error=False)
_bearer = Depends(bearer_scheme)


async def admin_dep(
    session: DbSession,
    credentials: HTTPAuthorizationCredentials | None = _bearer,
    settings: Settings = _settings_dep,
) -> Admin:
    """Resolve and return the admin named by the bearer token, or raise."""
    if credentials is None:
        raise AppError(ErrorCode.AUTH_REQUIRED)
    admin = auth_svc.resolve_admin(
        session,
        credentials.credentials,
        settings,
    )
    return admin


async def client_dep(
    session: DbSession,
    credentials: HTTPAuthorizationCredentials | None = _bearer,
    settings: Settings = _settings_dep,
) -> SessionContext:
    """Resolve and return the client session named by the bearer token, or raise."""
    if credentials is None:
        raise AppError(ErrorCode.SESSION_MISSING)
    context = license_svc.resolve_session(
        session,
        credentials.credentials,
        settings,
    )
    return context


def check_credentials(
    credentials: HTTPAuthorizationCredentials | None,
) -> str:
    """Ensure credentials are present and return the raw token."""
    if credentials is None:
        raise AppError(ErrorCode.SESSION_MISSING)
    token = credentials.credentials
    return token


def decode_service_claims(
    token: str,
    settings: Settings,
) -> dict[str, Any]:
    """Decode the service token into claims."""
    claims = decode_service_token(token, settings)
    return claims


def extract_session_id(
    claims: dict[str, Any],
) -> str:
    """Extract and validate the session id from claims."""
    session_id = claims.get("sid")
    if not session_id:
        raise AppError(ErrorCode.SESSION_INVALID)
    session_id = str(session_id)
    return session_id


def lookup_session_row(
    session: DbSession,
    session_id: str,
) -> Any:
    """Look up the active session row by jti."""
    row = session_repo.get_active_by_jti(session, session_id)
    if row is None:
        raise AppError(ErrorCode.SESSION_INVALID)
    return row


def lookup_license_row(
    session: DbSession,
    row: Any,
) -> Any:
    """Look up the license row for a session row."""
    license_row = license_repo.get_by_id(session, row.license_id)
    if license_row is None:
        raise AppError(ErrorCode.SESSION_INVALID)
    return license_row


def build_session_context(
    session_id: str,
    row: Any,
    license_row: Any,
    claims: dict[str, Any],
) -> SessionContext:
    """Build a SessionContext from resolved rows and claims."""
    context = SessionContext(
        session_id=session_id,
        row=row,
        license=license_row,
        claims=claims,
    )
    return context


async def service_dep(
    session: DbSession,
    credentials: HTTPAuthorizationCredentials | None = _bearer,
    settings: Settings = _settings_dep,
) -> SessionContext:
    """Resolve client session from an inter-service token."""
    token = check_credentials(credentials)
    claims = decode_service_claims(token, settings)
    session_id = extract_session_id(claims)
    row = lookup_session_row(session, session_id)
    license_row = lookup_license_row(session, row)
    context = build_session_context(
        session_id,
        row,
        license_row,
        claims,
    )
    return context


def decode_claims(
    token: str,
    settings: Settings,
) -> dict[str, Any]:
    """Decode the admin service token into claims."""
    claims = decode_service_token(token, settings)
    return claims


def extract_sid(
    claims: dict[str, Any],
) -> str:
    """Extract the sid from claims, falling back to sub."""
    sid = claims.get("sid")
    if sid is None:
        sid = claims.get("sub")
    sid = sid or ""
    sid = str(sid)
    return sid


def validate_admin_prefix(
    sid: str,
) -> None:
    """Ensure the sid starts with the admin prefix."""
    if not sid.startswith("admin:"):
        raise AppError(ErrorCode.ADMIN_AUTH_FAILED)


def parse_admin_id(
    sid: str,
) -> int:
    """Parse the admin id from the sid string."""
    try:
        admin_id = int(sid.split(":", 1)[1])
    except (ValueError, IndexError):
        raise AppError(ErrorCode.ADMIN_AUTH_FAILED) from None
    return admin_id


def lookup_admin_row(
    session: DbSession,
    admin_id: int,
) -> Any:
    """Look up the admin row by id."""
    admin_row = admin_repo.get_by_id(session, admin_id)
    if admin_row is None:
        raise AppError(ErrorCode.ADMIN_AUTH_FAILED)
    return admin_row


def return_admin(
    admin_row: Any,
) -> Admin:
    """Return the resolved admin row."""
    return admin_row


async def admin_service_dep(
    session: DbSession,
    credentials: HTTPAuthorizationCredentials | None = _bearer,
    settings: Settings = _settings_dep,
) -> Admin:
    """Resolve admin from an inter-service token (sid=admin:{id}, lid=0)."""
    token = check_credentials(credentials)
    claims = decode_claims(token, settings)
    sid = extract_sid(claims)
    validate_admin_prefix(sid)
    admin_id = parse_admin_id(sid)
    admin_row = lookup_admin_row(session, admin_id)
    result = return_admin(admin_row)
    return result


def extract_auth_header(
    request: Request,
) -> str:
    """Extract the authorization header value."""
    header = request.headers.get("authorization", "")
    return header


def try_client_token_decode(
    token: str,
    settings: Settings,
    group: str,
) -> str | None:
    """Try to decode a client token and return a key."""
    result = None
    try:
        from app.security.tokens import CLIENT_TOKEN_TYPE, decode_token
        claims = decode_token(token, settings, expected_type=CLIENT_TOKEN_TYPE)
        session_id = claims.get("sid")
        if session_id:
            result = f"{group}:session:{session_id}"
    except Exception:  # noqa: S110
        result = None
    return result


def try_admin_token_decode(
    token: str,
    settings: Settings,
    group: str,
) -> str | None:
    """Try to decode an admin token and return a key."""
    result = None
    try:
        from app.security.tokens import ADMIN_TOKEN_TYPE, decode_token
        claims = decode_token(token, settings, expected_type=ADMIN_TOKEN_TYPE)
        admin_id = claims.get("sub")
        if admin_id:
            result = f"{group}:admin:{admin_id}"
    except Exception:  # noqa: S110
        result = None
    return result


def fallback_ip_key(
    request: Request,
    group: str,
) -> str:
    """Build an IP-based key, falling back to anon when no IP."""
    ip = client_ip(request)
    if ip == "-":
        import uuid
        request_id = request.headers.get("x-request-id")
        if not request_id:
            request_id = uuid.uuid4().hex[:16]
        key = f"{group}:anon:{request_id}"
        return key
    key = f"{group}:ip:{ip}"
    return key


def fallback_anon_key(
    request: Request,
    group: str,
) -> str:
    """Build an anon key using request id or uuid."""
    import uuid
    request_id = request.headers.get("x-request-id")
    if not request_id:
        request_id = uuid.uuid4().hex[:16]
    key = f"{group}:anon:{request_id}"
    return key


def _rate_limit_key(
    request: Request,
    group: str,
    settings: Settings,
) -> str:
    """Construct a rate limit key that avoids collisions.

    For authenticated endpoints, prefer session/admin identity over IP.
    For unauthenticated endpoints, use IP with a fallback to a unique request identifier.
    """
    auth_header = extract_auth_header(request)
    starts_bearer = auth_header.startswith("Bearer ")
    if starts_bearer:
        token = auth_header[7:]
        client_key = try_client_token_decode(token, settings, group)
        if client_key is not None:
            return client_key
        admin_key = try_admin_token_decode(token, settings, group)
        if admin_key is not None:
            return admin_key
    ip_key = fallback_ip_key(request, group)
    return ip_key


def build_attr_map() -> dict[str, str]:
    """Build the group to attribute name map."""
    attr_map = {
        "auth": "RATE_LIMIT_AUTH_PER_MINUTE",
        "admin_login": "RATE_LIMIT_ADMIN_LOGIN_PER_MINUTE",
        "admin_api": "RATE_LIMIT_ADMIN_API_PER_MINUTE",
        "keyauth": "RATE_LIMIT_KEYAUTH_PER_MINUTE",
        "security_event": "RATE_LIMIT_SECURITY_EVENT_PER_MINUTE",
        "integrity": "RATE_LIMIT_INTEGRITY_PER_MINUTE",
    }
    return attr_map


def check_enabled(
    settings: Settings,
) -> bool:
    """Check whether rate limiting is enabled."""
    enabled = bool(settings.RATE_LIMIT_ENABLED)
    return enabled


def compute_key(
    request: Request,
    group: str,
    settings: Settings,
) -> str:
    """Compute the rate limit key."""
    key = _rate_limit_key(request, group, settings)
    return key


def check_limit(
    key: str,
    limit: int,
) -> Any:
    """Check the limit via the limiter."""
    decision = limiter.check(key, limit)
    return decision


def raise_rate_limited(
    decision: Any,
) -> None:
    """Raise if the decision is not allowed."""
    if not decision.allowed:
        raise AppError(
            ErrorCode.RATE_LIMITED,
            retry_after=decision.retry_after,
        )


def create_guard_function(
    group: str,
) -> Any:
    """Create a guard function for the given group."""
    attr_map = build_attr_map()
    attr = attr_map[group]

    async def _guard(request: Request) -> None:
        settings = request.app.state.settings
        enabled = check_enabled(settings)
        if not enabled:
            return
        key = compute_key(request, group, settings)
        limit = getattr(settings, attr)
        decision = check_limit(key, limit)
        raise_rate_limited(decision)

    return _guard


def _rate_limit_for(group: str) -> Any:
    """Build a per-request dependency that enforces a sliding-window limit."""
    guard = create_guard_function(group)
    return guard


auth_rate_limit = _rate_limit_for("auth")
admin_login_rate_limit = _rate_limit_for("admin_login")
admin_api_rate_limit = _rate_limit_for("admin_api")
keyauth_rate_limit = _rate_limit_for("keyauth")
security_event_rate_limit = _rate_limit_for("security_event")
integrity_rate_limit = _rate_limit_for("integrity")


def iso(value: datetime | None) -> str | None:
    """Render a datetime as an RFC 3339 string, or ``None`` when null."""
    if value is None:
        return None
    result = value.isoformat()
    return result


def unix(value: datetime | None) -> int | None:
    """Render a datetime as a unix-seconds integer, or ``None`` when null."""
    if value is None:
        return None
    timestamp = value.timestamp()
    result = int(timestamp)
    return result


def wire(value: Any) -> Any:
    """Recursively convert datetimes to RFC 3339 strings for JSON output."""
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        result = {}
        for key, val in value.items():
            converted_key = str(key)
            converted_val = wire(val)
            result[converted_key] = converted_val
        return result
    if isinstance(value, list):
        result = []
        for item in value:
            converted_item = wire(item)
            result.append(converted_item)
        return result
    if isinstance(value, tuple):
        result = []
        for item in value:
            converted_item = wire(item)
            result.append(converted_item)
        return result
    return value
