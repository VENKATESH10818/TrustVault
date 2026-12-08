import uuid

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.dependencies.auth import get_current_user
from app.models.user import User
from app.schemas.document import DocumentResponse
from app.services.authorization_service import AuthorizationService, DocumentOperation
from app.storage.local import LocalPrivateStorage

router = APIRouter(prefix="/documents", tags=["documents"])
settings = get_settings()


def get_storage_backend() -> LocalPrivateStorage:
    """Provide the configured private storage backend."""
    return LocalPrivateStorage(
        root_dir=settings.LOCAL_STORAGE_ROOT,
        max_size_bytes=settings.MAX_UPLOAD_SIZE_BYTES,
    )


@router.get("/{document_id}", response_model=DocumentResponse)
def get_document_metadata(
    document_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DocumentResponse:
    """Retrieve document metadata after full 5-step authorization check."""
    doc = AuthorizationService(db).authorize_document_access(
        user=current_user,
        document_id=document_id,
        operation=DocumentOperation.READ,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    return DocumentResponse.model_validate(doc)


@router.get("/{document_id}/download")
def download_document(
    document_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: LocalPrivateStorage = Depends(get_storage_backend),
) -> Response:
    """Stream private document content only after backend authorization verification."""
    doc = AuthorizationService(db).authorize_document_access(
        user=current_user,
        document_id=document_id,
        operation=DocumentOperation.READ,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    content = storage.read(doc.storage_key)
    return Response(
        content=content,
        media_type=doc.content_type,
        headers={
            "Content-Disposition": f'attachment; filename="{doc.original_filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
