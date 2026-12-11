from app.services.email_service import SMTPEmailSender


def get_email_sender() -> SMTPEmailSender:
    """Provide the configured SMTP email sender."""
    return SMTPEmailSender()
