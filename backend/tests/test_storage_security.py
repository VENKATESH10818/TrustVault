from fastapi.testclient import TestClient
import pytest

from app.core.exceptions import StorageValidationError
from app.storage.local import LocalPrivateStorage
from app.storage.r2 import R2PrivateStorage
import io
from botocore.exceptions import ClientError


class _FakeR2Body:
    def __init__(self, content: bytes) -> None:
        self._content = io.BytesIO(content)

    def read(self, size: int = -1) -> bytes:
        return self._content.read(size)


class _FakeR2Client:
    def __init__(self) -> None:
        self.objects: dict[str, dict] = {}

    def put_object(self, **kwargs) -> None:
        self.objects[kwargs["Key"]] = dict(kwargs)

    def get_object(self, **kwargs):
        key = kwargs["Key"]
        if key not in self.objects:
            raise ClientError(
                {"Error": {"Code": "404", "Message": "Not Found"}},
                "GetObject",
            )
        return {"Body": _FakeR2Body(self.objects[key]["Body"])}

    def delete_object(self, **kwargs) -> None:
        self.objects.pop(kwargs["Key"], None)

    def head_object(self, **kwargs) -> dict:
        key = kwargs["Key"]
        if key not in self.objects:
            raise ClientError(
                {"Error": {"Code": "404", "Message": "Not Found"}},
                "HeadObject",
            )
        return {}


def test_r2_private_storage_round_trip_and_unpredictable_key() -> None:
    client = _FakeR2Client()
    storage = R2PrivateStorage(
        account_id="example",
        access_key_id="key",
        secret_access_key="secret",
        bucket_name="private-documents",
        max_size_bytes=1024 * 1024,
        client=client,
    )

    stored = storage.save(
        filename="report.txt",
        content=b"private r2 document",
        declared_content_type="text/plain",
    )

    assert len(stored.storage_key) == 32
    assert storage.read(stored.storage_key) == b"private r2 document"
    assert storage.exists(stored.storage_key)

    storage.delete(stored.storage_key)
    assert not storage.exists(stored.storage_key)


def test_private_storage_cannot_be_accessed_directly_over_http(
    client: TestClient,
    private_storage: LocalPrivateStorage,
) -> None:
    stored = private_storage.save(filename="report.pdf", content=b"%PDF-1.7\n%secret")

    # Attempting to fetch via static-like paths must fail with 404
    assert client.get(f"/private_storage/{stored.storage_key}").status_code == 404
    assert client.get(f"/static/{stored.storage_key}").status_code == 404
    assert client.get(f"/{stored.storage_key}").status_code == 404


@pytest.mark.parametrize(
    "malicious_filename",
    [
        "../etc/passwd.txt",
        "..\\windows\\system32\\config.txt",
        "subdir/secret.pdf",
        "subdir\\secret.pdf",
        "evil\x00.pdf",
        "evil\r\n.pdf",
        "..",
        ".",
        "",
        "payload.exe",
        "xss.html",
        "vector.svg",
    ],
)
def test_invalid_paths_and_malicious_filenames_are_rejected(
    private_storage: LocalPrivateStorage,
    malicious_filename: str,
) -> None:
    with pytest.raises(StorageValidationError):
        private_storage.save(filename=malicious_filename, content=b"%PDF-1.7\nhello")


def test_magic_byte_spoofing_is_rejected(private_storage: LocalPrivateStorage) -> None:
    # HTML/script disguised with a .pdf extension must be rejected
    with pytest.raises(StorageValidationError):
        private_storage.save(filename="invoice.pdf", content=b"<script>alert(1)</script>")

    # Non-PNG bytes with .png extension must be rejected
    with pytest.raises(StorageValidationError):
        private_storage.save(filename="avatar.png", content=b"NOT_A_PNG_FILE")


def test_storage_key_is_unpredictable_and_read_blocks_traversal(
    private_storage: LocalPrivateStorage,
) -> None:
    stored = private_storage.save(filename="my_original_name.txt", content=b"hello trustvault")

    assert stored.storage_key != "my_original_name.txt"
    assert len(stored.storage_key) == 32
    assert private_storage.read(stored.storage_key) == b"hello trustvault"

    for bad_key in ("../etc/passwd", "..\\secret", "my_original_name.txt", "/etc/passwd"):
        with pytest.raises(StorageValidationError):
            private_storage.read(bad_key)
        with pytest.raises(StorageValidationError):
            private_storage.delete(bad_key)


def test_file_size_limits_are_enforced(private_storage: LocalPrivateStorage) -> None:
    with pytest.raises(StorageValidationError):
        private_storage.save(filename="empty.txt", content=b"")

    oversized = b"A" * (1024 * 1024 + 1)
    with pytest.raises(StorageValidationError):
        private_storage.save(filename="huge.txt", content=oversized)
