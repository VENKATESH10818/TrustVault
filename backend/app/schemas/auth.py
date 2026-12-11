from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class RegisterRequest(BaseModel):
    """User registration payload. Role and user ID are never client-controlled."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    full_name: str = Field(min_length=2, max_length=150)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("full_name")
    @classmethod
    def normalize_full_name(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Full name must be at least 2 non-whitespace characters.")
        return cleaned

    @field_validator("password")
    @classmethod
    def validate_password_complexity(cls, value: str) -> str:
        if not any(c.isupper() for c in value):
            raise ValueError("Password must include at least one uppercase letter.")
        if not any(c.islower() for c in value):
            raise ValueError("Password must include at least one lowercase letter.")
        if not any(c.isdigit() for c in value):
            raise ValueError("Password must include at least one digit.")
        return value


class LoginRequest(BaseModel):
    """User login payload."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class VerifyEmailRequest(BaseModel):
    """One-time email verification token."""

    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=32, max_length=200)


class ResendVerificationRequest(BaseModel):
    """Request a fresh email verification link."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr


class MessageResponse(BaseModel):
    """Generic status message response."""

    message: str
