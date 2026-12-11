from fastapi import HTTPException, status


class TrustVaultError(Exception):
    """Base domain exception for TrustVault."""

    def __init__(self, message: str, status_code: int = status.HTTP_400_BAD_REQUEST) -> None:
        self.message = message
        self.status_code = status_code
        super().__init__(message)


class AuthenticationError(TrustVaultError):
    """Raised when authentication fails or session is invalid."""

    def __init__(self, message: str = "Authentication required") -> None:
        super().__init__(message, status_code=status.HTTP_401_UNAUTHORIZED)


class AuthorizationError(TrustVaultError):
    """Raised when an authenticated user lacks permission."""

    def __init__(self, message: str = "Access denied") -> None:
        super().__init__(message, status_code=status.HTTP_403_FORBIDDEN)


class NotFoundError(TrustVaultError):
    """Raised when a requested resource does not exist."""

    def __init__(self, message: str = "Resource not found") -> None:
        super().__init__(message, status_code=status.HTTP_404_NOT_FOUND)


class ConflictError(TrustVaultError):
    """Raised on uniqueness or state conflicts."""

    def __init__(self, message: str = "Resource conflict") -> None:
        super().__init__(message, status_code=status.HTTP_409_CONFLICT)


class RateLimitError(TrustVaultError):
    """Raised when a client exceeds rate limits."""

    def __init__(
        self,
        message: str = "Too many requests. Please try again later.",
        retry_after: int = 1,
    ) -> None:
        self.retry_after = max(1, retry_after)
        super().__init__(message, status_code=status.HTTP_429_TOO_MANY_REQUESTS)


class RateLimitBackendUnavailableError(TrustVaultError):
    """Raised when shared rate limiting cannot be enforced."""

    def __init__(self) -> None:
        super().__init__(
            "Authentication is temporarily unavailable. Please try again later.",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


class EmailDeliveryError(TrustVaultError):
    """Raised when email verification cannot be configured or delivered."""

    def __init__(self, message: str = "Email delivery is temporarily unavailable.") -> None:
        super().__init__(message, status_code=status.HTTP_503_SERVICE_UNAVAILABLE)


class StorageValidationError(TrustVaultError):
    """Raised when uploaded file validation or path safety fails."""

    def __init__(self, message: str = "Invalid file upload") -> None:
        super().__init__(message, status_code=status.HTTP_400_BAD_REQUEST)


def to_http_exception(exc: TrustVaultError) -> HTTPException:
    """Convert a domain exception to an HTTPException."""
    return HTTPException(status_code=exc.status_code, detail=exc.message)
