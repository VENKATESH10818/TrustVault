from datetime import datetime, timedelta, timezone

from sqlalchemy import update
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
verification_ip_rate_limiter = DatabaseRateLimiter(max_attempts=10, window_seconds=3600)
verification_email_rate_limiter = DatabaseRateLimiter(max_attempts=3, window_seconds=3600)
verification_token_rate_limiter = DatabaseRateLimiter(max_attempts=20, window_seconds=60)
EMAIL_VERIFICATION_TTL = timedelta(hours=24)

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
    ) -> tuple[User, str]:
        ip_key = ip_address or "unknown"
        register_rate_limiter.check_and_record(self._db, f"reg:ip:{ip_key}")

        normalized_email = email.strip().lower()
        existing = self._users.get_by_email(normalized_email)
        if existing is not None:
            raise ConflictError("An account with this email already exists.")

        password_hash = hash_password(password)
        raw_verification_token = generate_opaque_token(32)
        now = datetime.now(timezone.utc)
        user = self._users.create(
            email=normalized_email,
            full_name=full_name,
            password_hash=password_hash,
            role=UserRole.USER,  # Always default to ordinary user
        )
        user.email_verification_token_hash = hash_session_token(raw_verification_token)
        user.email_verification_expires_at = now + EMAIL_VERIFICATION_TTL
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
        return user, raw_verification_token

    def verify_email(self, raw_token: str, ip_address: str | None = None) -> None:
        ip_key = ip_address or "unknown"
        verification_token_rate_limiter.check_and_record(
            self._db, f"email-verify:token-ip:{ip_key}"
        )

        token_hash = hash_session_token(raw_token)
        user = self._users.get_by_verification_token_hash(token_hash)
        now = datetime.now(timezone.utc)
        expires_at = user.email_verification_expires_at if user else None
        if expires_at is not None and expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if (
            user is None
            or user.email_verified_at is not None
            or expires_at is None
            or expires_at <= now
        ):
            raise AuthenticationError("Verification link is invalid or expired.")

        verified_user_id = self._db.execute(
            update(User)
            .where(
                User.id == user.id,
                User.email_verified_at.is_(None),
                User.email_verification_token_hash == token_hash,
                User.email_verification_expires_at > now,
            )
            .execution_options(synchronize_session=False)
            .values(
                email_verified_at=now,
                email_verification_token_hash=None,
                email_verification_expires_at=None,
            )
            .returning(User.id)
        ).scalar_one_or_none()
        if verified_user_id is None:
            self._db.rollback()
            raise AuthenticationError("Verification link is invalid or expired.")

        self._audit.record(
            action="EMAIL_VERIFICATION",
            resource_type="user",
            outcome="success",
            actor_id=verified_user_id,
            resource_id=verified_user_id,
        )
        self._db.commit()

    def resend_email_verification(
        self,
        *,
        email: str,
        ip_address: str | None = None,
    ) -> tuple[str, str] | None:
        normalized_email = email.strip().lower()
        ip_key = ip_address or "unknown"
        verification_ip_rate_limiter.check_and_record(
            self._db, f"email-verify:resend-ip:{ip_key}"
        )
        verification_email_rate_limiter.check_and_record(
            self._db, f"email-verify:resend-email:{normalized_email}"
        )

        user = self._users.get_by_email(normalized_email)
        if (
            user is None
            or not user.is_active
            or user.email_verified_at is not None
        ):
            return None

        raw_token = generate_opaque_token(32)
        user.email_verification_token_hash = hash_session_token(raw_token)
        user.email_verification_expires_at = datetime.now(timezone.utc) + EMAIL_VERIFICATION_TTL
        self._audit.record(
            action="EMAIL_VERIFICATION_RESEND",
            resource_type="user",
            outcome="success",
            actor_id=user.id,
            resource_id=user.id,
        )
        self._db.commit()
        return user.email, raw_token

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

        if user.email_verified_at is None:
            self._audit.record(
                action="LOGIN",
                resource_type="session",
                outcome="failure",
                actor_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"reason": "email_not_verified"},
            )
            self._db.commit()
            raise AuthenticationError("Verify your email address before signing in.")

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
