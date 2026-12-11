from email.message import EmailMessage
import smtplib
import ssl
from urllib.parse import quote

from app.core.config import Settings, get_settings
from app.core.exceptions import EmailDeliveryError


class SMTPEmailSender:
    """Send account-verification messages over authenticated TLS SMTP."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    def ensure_configured(self) -> None:
        required_settings = {
            "SMTP_HOST": self._settings.SMTP_HOST,
            "SMTP_USERNAME": self._settings.SMTP_USERNAME,
            "SMTP_PASSWORD": self._settings.SMTP_PASSWORD,
            "SMTP_FROM_ADDRESS": self._settings.SMTP_FROM_ADDRESS,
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
        message = EmailMessage()
        message["Subject"] = "Verify your TrustVault email address"
        message["From"] = str(self._settings.SMTP_FROM_ADDRESS)
        message["To"] = recipient
        message.set_content(
            "Verify your email address to activate your TrustVault account.\n\n"
            f"Open this link and click Verify Email within 24 hours:\n{verification_url}\n\n"
            "If you did not create this account, you can ignore this message."
        )

        try:
            context = ssl.create_default_context()
            if self._settings.SMTP_USE_SSL:
                with smtplib.SMTP_SSL(
                    self._settings.SMTP_HOST,
                    self._settings.SMTP_PORT,
                    timeout=10,
                    context=context,
                ) as client:
                    self._authenticate(client)
                    client.send_message(message)
            else:
                with smtplib.SMTP(
                    self._settings.SMTP_HOST,
                    self._settings.SMTP_PORT,
                    timeout=10,
                ) as client:
                    client.ehlo()
                    client.starttls(context=context)
                    client.ehlo()
                    self._authenticate(client)
                    client.send_message(message)
        except (OSError, smtplib.SMTPException) as exc:
            raise EmailDeliveryError(
                "We could not send the verification email. Please try requesting a new link."
            ) from exc

    def _authenticate(self, client: smtplib.SMTP | smtplib.SMTP_SSL) -> None:
        username = self._settings.SMTP_USERNAME
        password = self._settings.SMTP_PASSWORD
        if username is None or password is None:
            raise EmailDeliveryError("Authenticated SMTP credentials are required.")
        client.login(username, password.get_secret_value())
