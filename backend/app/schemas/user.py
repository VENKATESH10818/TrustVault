from datetime import datetime
import uuid

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models.user import UserRole


class UserResponse(BaseModel):
    """Authenticated user representation (never exposes password_hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: EmailStr
    full_name: str
    role: UserRole
    is_active: bool
    created_at: datetime


class UserRecipientResponse(BaseModel):
    """Minimal recipient representation for sharing search (omits role, status, and credentials)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: EmailStr
    full_name: str


class UserProfileUpdateRequest(BaseModel):
    """Self-service profile update (cannot modify role or active status)."""

    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(min_length=1, max_length=150)

    @field_validator("full_name")
    @classmethod
    def normalize_full_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Full name must not be blank.")
        return cleaned


class AuthSessionResponse(BaseModel):
    """Authenticated user + CSRF token response."""

    user: UserResponse
    csrf_token: str
