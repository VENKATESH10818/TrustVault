from collections.abc import Iterator
import hashlib
from pathlib import Path
import re
import uuid

from app.core.exceptions import NotFoundError, StorageValidationError
from app.storage.base import StorageBackend, StoredObject

# Strict allowlist of safe document formats and their magic-byte signatures
_ALLOWED_EXTENSIONS: dict[str, str] = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".txt": "text/plain",
}

_EQUIVALENT_DECLARED_MIMES: dict[str, set[str]] = {
    "application/pdf": {"application/pdf"},
    "image/png": {"image/png"},
    "image/jpeg": {"image/jpeg", "image/jpg"},
    "text/plain": {"text/plain"},
}

_STORAGE_KEY_PATTERN = re.compile(r"^[a-f0-9]{32}$")


def sanitize_display_filename(filename: str) -> str:
    """
    Sanitize an uploaded filename for display metadata only.

    Rejects path separators, null bytes, and traversal sequences.
    Never used as a physical storage path.
    """
    if not filename or "\x00" in filename:
        raise StorageValidationError("Invalid filename.")

    if any(ord(character) < 32 or ord(character) == 127 for character in filename):
        raise StorageValidationError("Invalid filename: control characters are forbidden.")

    if "/" in filename or "\\" in filename or ".." in filename:
        raise StorageValidationError("Invalid filename: path traversal characters are forbidden.")

    cleaned = Path(filename).name.strip()
    if not cleaned or cleaned in (".", ".."):
        raise StorageValidationError("Invalid filename.")

    return cleaned[:255]


def validate_file_content(
    filename: str,
    content: bytes,
    max_size_bytes: int,
    declared_content_type: str | None = None,
) -> tuple[str, str]:
    """
    Validate file size, extension, declared MIME type, and actual magic-byte / content signature.

    Returns (sanitized_filename, verified_content_type).
    """
    sanitized = sanitize_display_filename(filename)

    if not content:
        raise StorageValidationError("Empty files are not allowed.")

    if len(content) > max_size_bytes:
        raise StorageValidationError(f"File exceeds maximum allowed size of {max_size_bytes} bytes.")

    ext = Path(sanitized).suffix.lower()
    expected_mime = _ALLOWED_EXTENSIONS.get(ext)
    if expected_mime is None:
        raise StorageValidationError(f"Unsupported file extension: '{ext or 'none'}'.")

    if declared_content_type:
        normalized_declared = declared_content_type.split(";", 1)[0].strip().lower()
        if normalized_declared and normalized_declared != "application/octet-stream":
            allowed_declared = _EQUIVALENT_DECLARED_MIMES.get(expected_mime, {expected_mime})
            if normalized_declared not in allowed_declared:
                raise StorageValidationError("Declared MIME type does not match file extension.")

    if ext == ".pdf":
        if not content.startswith(b"%PDF-"):
            raise StorageValidationError("File content does not match PDF signature.")
    elif ext == ".png":
        if not content.startswith(b"\x89PNG\r\n\x1a\n"):
            raise StorageValidationError("File content does not match PNG signature.")
    elif ext in (".jpg", ".jpeg"):
        if not content.startswith(b"\xff\xd8\xff"):
            raise StorageValidationError("File content does not match JPEG signature.")
    elif ext == ".txt":
        if b"\x00" in content:
            raise StorageValidationError("Binary content is not allowed in text files.")
        try:
            content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StorageValidationError("Text file must be valid UTF-8.") from exc

    return sanitized, expected_mime


class LocalPrivateStorage(StorageBackend):
    """
    Local filesystem private storage backend.

    Files are stored outside any web-served directory under a random 32-hex UUID key
    with strict path-containment enforcement.
    """

    def __init__(self, root_dir: Path, max_size_bytes: int) -> None:
        self._root_dir = root_dir.resolve()
        self._root_dir.mkdir(parents=True, exist_ok=True)
        self._max_size_bytes = max_size_bytes

    def _resolve_safe_path(self, storage_key: str) -> Path:
        if not _STORAGE_KEY_PATTERN.fullmatch(storage_key):
            raise StorageValidationError("Invalid storage key format.")

        candidate = (self._root_dir / storage_key).resolve()
        if not candidate.is_relative_to(self._root_dir) or candidate == self._root_dir:
            raise StorageValidationError("Storage path escapes private root.")
        return candidate

    def save(self, *, filename: str, content: bytes, declared_content_type: str | None = None) -> StoredObject:
        sanitized, verified_mime = validate_file_content(
            filename,
            content,
            self._max_size_bytes,
            declared_content_type=declared_content_type,
        )
        storage_key = uuid.uuid4().hex
        target_path = self._resolve_safe_path(storage_key)

        with target_path.open("xb") as stored_file:
            stored_file.write(content)
        checksum = hashlib.sha256(content).hexdigest()

        return StoredObject(
            storage_key=storage_key,
            size_bytes=len(content),
            sha256_checksum=checksum,
            detected_content_type=verified_mime,
            sanitized_filename=sanitized,
        )

    def read(self, storage_key: str) -> bytes:
        target_path = self._resolve_safe_path(storage_key)
        if not target_path.is_file():
            raise NotFoundError("Stored document content not found.")
        return target_path.read_bytes()

    def open_stream(self, storage_key: str, chunk_size: int = 65536) -> Iterator[bytes]:
        target_path = self._resolve_safe_path(storage_key)
        if not target_path.is_file():
            raise NotFoundError("Stored document content not found.")

        def _iter_chunks() -> Iterator[bytes]:
            with target_path.open("rb") as stored_file:
                while True:
                    chunk = stored_file.read(chunk_size)
                    if not chunk:
                        break
                    yield chunk

        return _iter_chunks()

    def delete(self, storage_key: str) -> None:
        target_path = self._resolve_safe_path(storage_key)
        if target_path.is_file():
            target_path.unlink()

    def exists(self, storage_key: str) -> bool:
        target_path = self._resolve_safe_path(storage_key)
        return target_path.is_file()
