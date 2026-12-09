import hashlib
import hmac
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from argon2.low_level import Type

from app.core.config import get_settings

# Explicitly configure Argon2id per OWASP recommendations
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash in constant time."""
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def needs_password_rehash(password_hash: str) -> bool:
    """Return True if the stored Argon2id hash should be upgraded."""
    return _password_hasher.check_needs_rehash(password_hash)


def generate_opaque_token(num_bytes: int = 32) -> str:
    """Generate a cryptographically random URL-safe token."""
    return secrets.token_urlsafe(num_bytes)


def hash_session_token(raw_token: str) -> str:
    """
    Compute an HMAC-SHA256 digest of a session or CSRF token.

    Plaintext tokens are never stored in the database; only their 64-char hex digest is persisted.
    """
    secret = get_settings().SECRET_KEY.encode("utf-8")
    return hmac.new(secret, raw_token.encode("utf-8"), hashlib.sha256).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    """Compare two strings in constant time to prevent timing side-channels."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def get_audit_hmac_key() -> bytes:
    """
    Return the key used for tamper-evident audit log HMAC-SHA256 chaining.

    Uses AUDIT_HMAC_SECRET when configured; otherwise derives an isolated subkey
    from SECRET_KEY with domain separation so audit keys remain outside the database.
    """
    settings = get_settings()
    if settings.AUDIT_HMAC_SECRET:
        return settings.AUDIT_HMAC_SECRET.encode("utf-8")
    return hmac.new(
        settings.SECRET_KEY.encode("utf-8"),
        b"trustvault-audit-hmac-v1",
        hashlib.sha256,
    ).digest()


def compute_audit_hmac(payload: str) -> str:
    """Compute hex-encoded HMAC-SHA256 over a canonical audit record payload."""
    return hmac.new(get_audit_hmac_key(), payload.encode("utf-8"), hashlib.sha256).hexdigest()

