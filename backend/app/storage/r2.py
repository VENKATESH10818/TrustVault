from collections.abc import Iterator
import hashlib
import re
import uuid

import boto3
from botocore.exceptions import ClientError

from app.core.exceptions import NotFoundError, StorageValidationError
from app.storage.base import StorageBackend, StoredObject
from app.storage.local import validate_file_content

_STORAGE_KEY_PATTERN = re.compile(r"^[a-f0-9]{32}$")


class R2PrivateStorage(StorageBackend):
    """Private Cloudflare R2 storage through the S3-compatible API."""

    def __init__(
        self,
        account_id: str,
        access_key_id: str,
        secret_access_key: str,
        bucket_name: str,
        max_size_bytes: int,
        endpoint_url: str | None = None,
        client=None,
    ) -> None:
        self._bucket_name = bucket_name
        self._max_size_bytes = max_size_bytes
        self._client = client or boto3.client(
            "s3",
            endpoint_url=endpoint_url or f"https://{account_id}.r2.cloudflarestorage.com",
            aws_access_key_id=access_key_id,
            aws_secret_access_key=secret_access_key,
            region_name="auto",
        )

    def _validate_key(self, storage_key: str) -> str:
        if not _STORAGE_KEY_PATTERN.fullmatch(storage_key):
            raise StorageValidationError("Invalid storage key format.")
        return storage_key

    def save(
        self,
        *,
        filename: str,
        content: bytes,
        declared_content_type: str | None = None,
    ) -> StoredObject:
        sanitized, verified_mime = validate_file_content(
            filename,
            content,
            self._max_size_bytes,
            declared_content_type,
        )
        storage_key = uuid.uuid4().hex
        self._validate_key(storage_key)
        self._client.put_object(
            Bucket=self._bucket_name,
            Key=storage_key,
            Body=content,
            ContentType=verified_mime,
            CacheControl="no-store, no-cache, must-revalidate, private",
        )
        return StoredObject(
            storage_key=storage_key,
            size_bytes=len(content),
            sha256_checksum=hashlib.sha256(content).hexdigest(),
            detected_content_type=verified_mime,
            sanitized_filename=sanitized,
        )

    def read(self, storage_key: str) -> bytes:
        key = self._validate_key(storage_key)
        try:
            response = self._client.get_object(Bucket=self._bucket_name, Key=key)
            body = response["Body"]
            return body.read()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in ("NoSuchKey", "404", "NotFound"):
                raise NotFoundError("Stored document content not found.") from exc
            raise

    def open_stream(self, storage_key: str, chunk_size: int = 65536) -> Iterator[bytes]:
        key = self._validate_key(storage_key)
        try:
            response = self._client.get_object(Bucket=self._bucket_name, Key=key)
            body = response["Body"]

            def _iter_chunks() -> Iterator[bytes]:
                while True:
                    chunk = body.read(chunk_size)
                    if not chunk:
                        break
                    yield chunk

            return _iter_chunks()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in ("NoSuchKey", "404", "NotFound"):
                raise NotFoundError("Stored document content not found.") from exc
            raise

    def delete(self, storage_key: str) -> None:
        key = self._validate_key(storage_key)
        self._client.delete_object(Bucket=self._bucket_name, Key=key)

    def exists(self, storage_key: str) -> bool:
        key = self._validate_key(storage_key)
        try:
            self._client.head_object(Bucket=self._bucket_name, Key=key)
            return True
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in ("404", "NoSuchKey", "NotFound"):
                return False
            raise
