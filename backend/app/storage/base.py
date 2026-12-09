from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass


@dataclass(frozen=True)
class StoredObject:
    """Metadata returned after storing an object in private storage."""

    storage_key: str
    size_bytes: int
    sha256_checksum: str
    detected_content_type: str
    sanitized_filename: str


class StorageBackend(ABC):
    """
    Abstract private storage backend.

    Designed so local filesystem storage can be swapped for S3/GCS/Azure Blob
    in production without changing service or authorization layers.
    """

    @abstractmethod
    def save(self, *, filename: str, content: bytes, declared_content_type: str | None = None) -> StoredObject:
        """Validate and persist file bytes under an unpredictable storage key."""

    @abstractmethod
    def read(self, storage_key: str) -> bytes:
        """Read file bytes for a validated storage key."""

    @abstractmethod
    def open_stream(self, storage_key: str, chunk_size: int = 65536) -> Iterator[bytes]:
        """Stream file bytes in chunks for a validated storage key."""

    @abstractmethod
    def delete(self, storage_key: str) -> None:
        """Delete a stored object by its storage key."""

    @abstractmethod
    def exists(self, storage_key: str) -> bool:
        """Return True if the storage key exists."""
