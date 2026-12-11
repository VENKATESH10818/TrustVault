from fastapi import Cookie, Depends, Header, Request
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.core.security import constant_time_equals, hash_session_token
from app.models.session import UserSession
from app.models.user import User, UserRole
from app.repositories.session_repo import SessionRepository

settings = get_settings()


def get_current_session(
    request: Request,
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(default=None, alias=settings.SESSION_COOKIE_NAME),
) -> UserSession:
    """Validate the session cookie against the live PostgreSQL sessions table."""
    if not session_token:
        raise AuthenticationError("Authentication required.")

    token_hash = hash_session_token(session_token)
    session = SessionRepository(db).get_active_by_token_hash(token_hash)
    if session is None or session.user is None or not session.user.is_active:
        raise AuthenticationError("Invalid or expired session.")

    return session


def get_current_user(
    session: UserSession = Depends(get_current_session),
) -> User:
    """Return the authenticated user derived strictly from the server-side session."""
    return session.user


def verify_csrf(
    request: Request,
    session: UserSession = Depends(get_current_session),
    x_csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
) -> UserSession:
    """Enforce CSRF token verification on cookie-authenticated state-changing requests."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return session

    if not x_csrf_token:
        raise AuthorizationError("Missing CSRF token.")

    presented_hash = hash_session_token(x_csrf_token)
    if not constant_time_equals(presented_hash, session.csrf_token_hash):
        raise AuthorizationError("Invalid CSRF token.")

    return session


def get_client_ip(request: Request) -> str | None:
    """Resolve client IP, honoring X-Forwarded-For only when TRUST_PROXY_HEADERS is enabled."""
    if settings.TRUST_PROXY_HEADERS:
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            first_hop = forwarded_for.split(",", 1)[0].strip()
            if first_hop:
                return first_hop
    if request.client:
        return request.client.host
    return None


def require_admin(user: User = Depends(get_current_user)) -> User:
    """Require the authenticated user to have the ADMIN role."""
    if user.role != UserRole.ADMIN:
        raise AuthorizationError("Administrator privileges required.")
    return user
