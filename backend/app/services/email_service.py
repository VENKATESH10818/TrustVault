import logging
from urllib.parse import quote

import httpx

from app.core.config import Settings, get_settings
from app.core.exceptions import EmailDeliveryError


logger = logging.getLogger(__name__)
RESEND_EMAILS_URL = "https://api.resend.com/emails"


class ResendEmailSender:
    """Send account-verification messages through Resend's HTTPS API."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    def ensure_configured(self) -> None:
        required_settings = {
            "RESEND_API_KEY": self._settings.RESEND_API_KEY,
            "EMAIL_FROM_ADDRESS": self._settings.EMAIL_FROM_ADDRESS,
            "PUBLIC_APP_URL": self._settings.PUBLIC_APP_URL,
        }
        missing_settings = [
            name for name, value in required_settings.items() if not value
        ]
        if missing_settings:
            raise EmailDeliveryError(
                "Email verification is not configured. Missing settings: "
                f"{', '.join(missing_settings)}."
            )

    def send_verification_email(self, recipient: str, token: str) -> None:
        self.ensure_configured()
        verification_url = (
            f"{self._settings.PUBLIC_APP_URL.rstrip('/')}/#verify_email={quote(token, safe='')}"
        )
        api_key = self._settings.RESEND_API_KEY
        if api_key is None:
            raise EmailDeliveryError("The email provider API key is required.")
        try:
            response = httpx.post(
                RESEND_EMAILS_URL,
                headers={"Authorization": f"Bearer {api_key.get_secret_value()}"},
                json={
                    "from": str(self._settings.EMAIL_FROM_ADDRESS),
                    "to": [recipient],
                    "subject": "Verify your TrustVault email address",
                    "text": (
                        "Verify your email address to activate your TrustVault account.\n\n"
                        f"Open this link and click Verify Email within 24 hours:\n{verification_url}\n\n"
                        "If you did not create this account, you can ignore this message."
                    ),
                },
                timeout=10.0,
            )
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            logger.warning(
                "Verification email provider rejected the request (HTTP %d)",
                exc.response.status_code,
            )
            raise EmailDeliveryError(
                "We could not send the verification email. Please try requesting a new link."
            ) from exc
        except httpx.RequestError as exc:
            logger.warning(
                "Verification email provider request failed (%s)",
                type(exc).__name__,
            )
            raise EmailDeliveryError(
                "We could not send the verification email. Please try requesting a new link."
            ) from exc
