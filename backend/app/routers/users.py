from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.dependencies.auth import get_current_user, verify_csrf
from app.models.session import UserSession
from app.models.user import User
from app.repositories.user_repo import UserRepository
from app.schemas.user import (
    UserProfileUpdateRequest,
    UserRecipientResponse,
    UserResponse,
)

router = APIRouter(prefix="/users", tags=["users"])


@router.get("/me", response_model=UserResponse)
def get_my_profile(current_user: User = Depends(get_current_user)) -> UserResponse:
    """Return authenticated user profile derived strictly from server-side session."""
    return UserResponse.model_validate(current_user)


@router.patch("/me", response_model=UserResponse)
def update_my_profile(
    payload: UserProfileUpdateRequest,
    current_user: User = Depends(get_current_user),
    _session: UserSession = Depends(verify_csrf),
    db: Session = Depends(get_db),
) -> UserResponse:
    """Allow authenticated user to update their own display name (never role or status)."""
    updated = UserRepository(db).update_full_name(current_user, payload.full_name)
    db.commit()
    db.refresh(updated)
    return UserResponse.model_validate(updated)


@router.get("/search", response_model=list[UserRecipientResponse])
def search_recipients(
    q: str = Query(default="", max_length=100),
    limit: int = Query(default=20, ge=1, le=50),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[UserRecipientResponse]:
    """
    Search active users as sharing recipients without exposing sensitive attributes.

    Never returns password_hash, role, or account status.
    """
    users = UserRepository(db).search_active_recipients(
        query=q,
        exclude_user_id=current_user.id,
        limit=limit,
    )
    return [UserRecipientResponse.model_validate(user) for user in users]
