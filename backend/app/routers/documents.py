import uuid
from urllib.parse import quote
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.dependencies.auth import get_current_user, verify_csrf
from app.models.session import UserSession
from app.models.user import User
from app.schemas.document import DocumentResponse
from app.schemas.share import ShareCreateRequest, ShareResponse
from app.services.authorization_service import AuthorizationService, DocumentOperation
from app.services.document_service import DocumentService
from app.services.sharing_service import SharingService
from app.storage.base import StorageBackend
from app.storage.local import LocalPrivateStorage

router = APIRouter(prefix="/documents", tags=["documents"])
settings = get_settings()


def get_storage_backend() -> StorageBackend:
    """Provide the configured private storage backend."""
    return LocalPrivateStorage(
        root_dir=settings.LOCAL_STORAGE_ROOT,
        max_size_bytes=settings.MAX_UPLOAD_SIZE_BYTES,
    )


@router.post("", response_model=DocumentResponse, status_code=status.HTTP_201_CREATED)
async def upload_document(
    request: Request,
    title: Annotated[str, Form(min_length=1, max_length=255)],
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    _session: UserSession = Depends(verify_csrf),
    db: Session = Depends(get_db),
    storage: StorageBackend = Depends(get_storage_backend),
) -> DocumentResponse:
    """Validate and privately store an upload owned by the authenticated user."""
    try:
        normalized_title = title.strip()
        if not normalized_title:
            raise HTTPException(status_code=422, detail="Document title must not be blank.")
        content = await file.read(settings.MAX_UPLOAD_SIZE_BYTES + 1)
        document = DocumentService(db, storage).upload(
            owner_id=current_user.id,
            title=normalized_title,
            filename=file.filename or "",
            content=content,
            declared_content_type=file.content_type,
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        )
        return DocumentResponse.model_validate(document)
    finally:
        await file.close()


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


@router.post(
    "/{document_id}/shares",
    response_model=ShareResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_document_share(
    document_id: uuid.UUID,
    payload: ShareCreateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    _session: UserSession = Depends(verify_csrf),
    db: Session = Depends(get_db),
) -> ShareResponse:
    """Grant an explicit permission only when the caller owns or administers the document."""
    document = AuthorizationService(db).authorize_document_access(
        user=current_user,
        document_id=document_id,
        operation=DocumentOperation.SHARE,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    share = SharingService(db).grant(
        document_id=document_id,
        granted_by_id=current_user.id,
        document_owner_id=document.owner_id,
        recipient_email=str(payload.recipient_email),
        permission=payload.permission,
        expires_at=payload.expires_at,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    return ShareResponse.model_validate(share)


@router.delete(
    "/{document_id}/shares/{share_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def revoke_document_share(
    document_id: uuid.UUID,
    share_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    _session: UserSession = Depends(verify_csrf),
    db: Session = Depends(get_db),
) -> Response:
    """Revoke a share without deleting its historical record."""
    AuthorizationService(db).authorize_document_access(
        user=current_user,
        document_id=document_id,
        operation=DocumentOperation.SHARE,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    SharingService(db).revoke(
        document_id=document_id,
        share_id=share_id,
        revoked_by_id=current_user.id,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{document_id}/download")
def download_document(
    document_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: StorageBackend = Depends(get_storage_backend),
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
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(doc.original_filename, safe='')}",
            "X-Content-Type-Options": "nosniff",
        },
    )
