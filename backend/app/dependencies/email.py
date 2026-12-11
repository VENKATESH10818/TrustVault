from app.services.email_service import ResendEmailSender


def get_email_sender() -> ResendEmailSender:
    """Provide the configured Resend email sender."""
    return ResendEmailSender()
