from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import AuthenticationError, ConflictError
from app.core.rate_limit import DatabaseRateLimiter
from app.core.security import (
    generate_opaque_token,
    hash_password,
    hash_session_token,
    needs_password_rehash,
    verify_password,
)
from app.models.session import UserSession
from app.models.user import User, UserRole
from app.repositories.session_repo import SessionRepository
from app.repositories.user_repo import UserRepository
from app.services.audit_service import AuditService

settings = get_settings()

# Module-level rate limiters for login and registration attempts
login_rate_limiter = DatabaseRateLimiter(
    max_attempts=settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS,
    window_seconds=settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS,
)
register_rate_limiter = DatabaseRateLimiter(
    max_attempts=settings.REGISTER_RATE_LIMIT_MAX_ATTEMPTS,
    window_seconds=settings.REGISTER_RATE_LIMIT_WINDOW_SECONDS,
)

# Pre-computed dummy Argon2id hash used to equalize timing when email does not exist
_DUMMY_HASH = hash_password("TrustVault-Dummy-Timing-Guard-99!")


class AuthService:
    """Handles user registration, login, and server-side session lifecycle."""

    def __init__(self, db: Session) -> None:
        self._db = db
        self._users = UserRepository(db)
        self._sessions = SessionRepository(db)
        self._audit = AuditService(db)

    def register(
        self,
        *,
        email: str,
        full_name: str,
        password: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> User:
        ip_key = ip_address or "unknown"
        register_rate_limiter.check_and_record(self._db, f"reg:ip:{ip_key}")

        normalized_email = email.strip().lower()
        existing = self._users.get_by_email(normalized_email)
        if existing is not None:
            raise ConflictError("An account with this email already exists.")

        password_hash = hash_password(password)
        user = self._users.create(
            email=normalized_email,
            full_name=full_name,
            password_hash=password_hash,
            role=UserRole.USER,  # Always default to ordinary user
        )
        self._audit.record(
            action="REGISTER",
            resource_type="user",
            outcome="success",
            actor_id=user.id,
            resource_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        self._db.commit()
        self._db.refresh(user)
        return user

    def login(
        self,
        *,
        email: str,
        password: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> tuple[User, str, str]:
        normalized_email = email.strip().lower()
        ip_key = ip_address or "unknown"
        login_rate_limiter.check_and_record(self._db, f"ip:{ip_key}")
        login_rate_limiter.check_and_record(self._db, f"acct:{ip_key}:{normalized_email}")

        user = self._users.get_by_email(normalized_email)
        if user is None:
            verify_password(password, _DUMMY_HASH)
            self._audit.record(
                action="LOGIN",
                resource_type="session",
                outcome="failure",
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"reason": "invalid_credentials"},
            )
            self._db.commit()
            raise AuthenticationError("Invalid email or password.")

        if not verify_password(password, user.password_hash) or not user.is_active:
            self._audit.record(
                action="LOGIN",
                resource_type="session",
                outcome="failure",
                actor_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"reason": "invalid_credentials_or_inactive"},
            )
            self._db.commit()
            raise AuthenticationError("Invalid email or password.")

        if needs_password_rehash(user.password_hash):
            self._users.update_password_hash(user, hash_password(password))

        raw_session_token = generate_opaque_token(32)
        raw_csrf_token = generate_opaque_token(32)
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=settings.SESSION_TTL_MINUTES)

        session = self._sessions.create(
            user_id=user.id,
            token_hash=hash_session_token(raw_session_token),
            csrf_token_hash=hash_session_token(raw_csrf_token),
            expires_at=expires_at,
            ip_address=ip_address,
            user_agent=user_agent,
        )

        self._audit.record(
            action="LOGIN",
            resource_type="session",
            outcome="success",
            actor_id=user.id,
            resource_id=session.id,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        self._db.commit()
        login_rate_limiter.reset(self._db, f"acct:{ip_key}:{normalized_email}")
        return user, raw_session_token, raw_csrf_token

    def logout(
        self,
        *,
        session: UserSession,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> None:
        self._sessions.revoke(session)
        self._audit.record(
            action="LOGOUT",
            resource_type="session",
            outcome="success",
            actor_id=session.user_id,
            resource_id=session.id,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        self._db.commit()
