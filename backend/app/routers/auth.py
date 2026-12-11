from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.dependencies.auth import get_client_ip, get_current_user, verify_csrf
from app.dependencies.email import get_email_sender
from app.models.session import UserSession
from app.models.user import User
from app.schemas.auth import (
    LoginRequest,
    MessageResponse,
    RegisterRequest,
    ResendVerificationRequest,
    VerifyEmailRequest,
)
from app.schemas.user import AuthSessionResponse, UserResponse
from app.services.auth_service import AuthService
from app.services.email_service import ResendEmailSender

router = APIRouter(prefix="/auth", tags=["auth"])
settings = get_settings()


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
    email_sender: ResendEmailSender = Depends(get_email_sender),
) -> UserResponse:
    """Register a pending account and email a one-time verification link."""
    email_sender.ensure_configured()
    user, raw_token = AuthService(db).register(
        email=payload.email,
        full_name=payload.full_name,
        password=payload.password,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    email_sender.send_verification_email(user.email, raw_token)
    return UserResponse.model_validate(user)


@router.post("/verify-email", response_model=MessageResponse)
def verify_email(
    payload: VerifyEmailRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Verify an email address using its single-use, time-limited token."""
    AuthService(db).verify_email(payload.token, ip_address=get_client_ip(request))
    return MessageResponse(message="Email verified. You can now sign in.")


@router.post(
    "/resend-verification",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def resend_verification(
    payload: ResendVerificationRequest,
    request: Request,
    db: Session = Depends(get_db),
    email_sender: ResendEmailSender = Depends(get_email_sender),
) -> MessageResponse:
    """Send a fresh verification link without disclosing whether an account exists."""
    email_sender.ensure_configured()
    verification = AuthService(db).resend_email_verification(
        email=str(payload.email),
        ip_address=get_client_ip(request),
    )
    if verification is not None:
        recipient, raw_token = verification
        email_sender.send_verification_email(recipient, raw_token)
    return MessageResponse(
        message="If an unverified account exists for that address, a verification email has been sent."
    )


@router.post("/login", response_model=AuthSessionResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    """Authenticate a user and establish a server-side session with HttpOnly cookie."""
    user, raw_session_token, raw_csrf_token = AuthService(db).login(
        email=payload.email,
        password=payload.password,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )

    max_age = settings.SESSION_TTL_MINUTES * 60
    response.set_cookie(
        key=settings.SESSION_COOKIE_NAME,
        value=raw_session_token,
        max_age=max_age,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )
    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=raw_csrf_token,
        max_age=max_age,
        httponly=False,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )

    return AuthSessionResponse(
        user=UserResponse.model_validate(user),
        csrf_token=raw_csrf_token,
    )


@router.post("/logout", response_model=MessageResponse)
def logout(
    request: Request,
    response: Response,
    session: UserSession = Depends(verify_csrf),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Invalidate the current server-side session and clear cookies."""
    AuthService(db).logout(
        session=session,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    response.delete_cookie(
        key=settings.SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
    )
    response.delete_cookie(
        key=settings.CSRF_COOKIE_NAME,
        path="/",
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
    )
    return MessageResponse(message="Logged out successfully.")


@router.get("/me", response_model=UserResponse)
def me(current_user: User = Depends(get_current_user)) -> UserResponse:
    """Return the currently authenticated user."""
    return UserResponse.model_validate(current_user)
