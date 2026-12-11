import uuid

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.models.user import User, UserRole


class UserRepository:
    """Database operations for User entities."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def get_by_id(self, user_id: uuid.UUID) -> User | None:
        return self._db.get(User, user_id)

    def get_by_email(self, email: str) -> User | None:
        normalized = email.strip().lower()
        stmt = select(User).where(User.email == normalized)
        return self._db.scalar(stmt)

    def get_by_verification_token_hash(self, token_hash: str) -> User | None:
        stmt = select(User).where(User.email_verification_token_hash == token_hash)
        return self._db.scalar(stmt)

    def search_active_recipients(
        self,
        *,
        query: str,
        exclude_user_id: uuid.UUID,
        limit: int = 20,
    ) -> list[User]:
        stmt = select(User).where(
            User.is_active.is_(True),
            User.email_verified_at.is_not(None),
            User.id != exclude_user_id,
        )
        cleaned = query.strip()
        if cleaned:
            escaped = (
                cleaned.replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            pattern = f"%{escaped}%"
            stmt = stmt.where(
                or_(
                    User.email.ilike(pattern, escape="\\"),
                    User.full_name.ilike(pattern, escape="\\"),
                )
            )
        stmt = stmt.order_by(User.full_name.asc(), User.email.asc()).limit(limit)
        return list(self._db.scalars(stmt).all())

    def create(self, email: str, full_name: str, password_hash: str, role: UserRole = UserRole.USER) -> User:
        user = User(
            email=email.strip().lower(),
            full_name=full_name.strip(),
            password_hash=password_hash,
            role=role,
            is_active=True,
        )
        self._db.add(user)
        self._db.flush()
        return user

    def update_full_name(self, user: User, full_name: str) -> User:
        user.full_name = full_name.strip()
        self._db.add(user)
        self._db.flush()
        return user

    def update_password_hash(self, user: User, new_hash: str) -> None:
        user.password_hash = new_hash
        self._db.add(user)
        self._db.flush()
