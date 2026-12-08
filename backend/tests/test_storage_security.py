from fastapi.testclient import TestClient
import pytest

from app.core.exceptions import StorageValidationError
from app.storage.local import LocalPrivateStorage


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
