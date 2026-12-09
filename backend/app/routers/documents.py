from typing import Annotated
from urllib.parse import quote
import uuid

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import Response, StreamingResponse
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.dependencies.auth import get_current_user, verify_csrf
from app.models.session import UserSession
from app.models.user import User, UserRole
from app.schemas.document import (
    DocumentDetailResponse,
    DocumentResponse,
    DocumentUpdateRequest,
    OwnedDocumentItemResponse,
    SharedDocumentItemResponse,
)
from app.schemas.share import (
    ShareCreateRequest,
    ShareDetailResponse,
    ShareResponse,
    ShareUpdateRequest,
)
from app.services.authorization_service import AuthorizationService, DocumentOperation
from app.services.document_service import DocumentService
from app.services.sharing_service import SharingService
from app.storage.base import StorageBackend
from app.storage.local import LocalPrivateStorage
from app.storage.r2 import R2PrivateStorage

router = APIRouter(prefix="/documents", tags=["documents"])
settings = get_settings()

_PRIVATE_DELIVERY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store, no-cache, must-revalidate, private",
    "Pragma": "no-cache",
}


def get_storage_backend() -> StorageBackend:
    """Provide the configured private storage backend."""
    if settings.STORAGE_BACKEND == "r2":
        return R2PrivateStorage(
            account_id=settings.R2_ACCOUNT_ID or "",
            access_key_id=settings.R2_ACCESS_KEY_ID or "",
            secret_access_key=settings.R2_SECRET_ACCESS_KEY or "",
            bucket_name=settings.R2_BUCKET_NAME or "",
            max_size_bytes=settings.MAX_UPLOAD_SIZE_BYTES,
            endpoint_url=settings.R2_ENDPOINT_URL,
        )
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


@router.get("/owned", response_model=list[OwnedDocumentItemResponse])
def list_owned_documents(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[OwnedDocumentItemResponse]:
    """List private and shared documents owned by the authenticated user."""
    rows = DocumentService(db).list_owned_with_share_counts(current_user.id)
    result: list[OwnedDocumentItemResponse] = []
    for doc, share_count in rows:
        base = DocumentResponse.model_validate(doc).model_dump()
        result.append(
            OwnedDocumentItemResponse(
                **base,
                effective_permission="owner",
                active_share_count=share_count,
                is_shared=share_count > 0,
            )
        )
    return result


@router.get("/shared-with-me", response_model=list[SharedDocumentItemResponse])
def list_shared_with_me_documents(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[SharedDocumentItemResponse]:
    """List documents with an active, non-revoked share for the authenticated user."""
    shares = SharingService(db).list_shared_with_user(current_user.id)
    result: list[SharedDocumentItemResponse] = []
    for share in shares:
        doc = share.document
        base = DocumentResponse.model_validate(doc).model_dump()
        result.append(
            SharedDocumentItemResponse(
                **base,
                permission=share.permission.value,
                share_id=share.id,
                shared_at=share.created_at,
                expires_at=share.expires_at,
                owner_email=doc.owner.email,
                owner_name=doc.owner.full_name,
            )
        )
    return result


@router.get("/{document_id}", response_model=DocumentDetailResponse)
def get_document_metadata(
    document_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DocumentDetailResponse:
    """Retrieve document metadata after live authorization check."""
    doc, effective_permission = AuthorizationService(db).authorize_with_permission(
        user=current_user,
        document_id=document_id,
        operation=DocumentOperation.VIEW,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    base = DocumentResponse.model_validate(doc).model_dump()
    return DocumentDetailResponse(
        **base,
        effective_permission=effective_permission,
        owner_email=doc.owner.email if doc.owner else None,
        owner_name=doc.owner.full_name if doc.owner else None,
    )


@router.patch("/{document_id}", response_model=DocumentResponse)
def update_document_metadata(
    document_id: uuid.UUID,
    payload: DocumentUpdateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    _session: UserSession = Depends(verify_csrf),
    db: Session = Depends(get_db),
) -> DocumentResponse:
    """Update document metadata (owner or authorized admin only)."""
    doc = AuthorizationService(db).authorize_document_access(
        user=current_user,
        document_id=document_id,
        operation=DocumentOperation.UPDATE,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    updated = DocumentService(db).update_metadata(
        document=doc,
        actor_id=current_user.id,
        title=payload.title,
        as_admin=(current_user.role == UserRole.ADMIN and doc.owner_id != current_user.id),
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    return DocumentResponse.model_validate(updated)


@router.delete("/{document_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_document(
    document_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    _session: UserSession = Depends(verify_csrf),
    db: Session = Depends(get_db),
    storage: StorageBackend = Depends(get_storage_backend),
) -> Response:
    """Soft-delete document, revoke all active shares, and remove stored bytes (owner/admin only)."""
    doc = AuthorizationService(db).authorize_document_access(
        user=current_user,
        document_id=document_id,
        operation=DocumentOperation.DELETE,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    DocumentService(db, storage).delete(
        document=doc,
        actor_id=current_user.id,
        as_admin=(current_user.role == UserRole.ADMIN and doc.owner_id != current_user.id),
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{document_id}/view")
def view_document(
    document_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: StorageBackend = Depends(get_storage_backend),
) -> StreamingResponse:
    """Stream private document inline for VIEW/DOWNLOAD/owner/admin after live DB authorization."""
    doc, effective_permission = AuthorizationService(db).authorize_with_permission(
        user=current_user,
        document_id=document_id,
        operation=DocumentOperation.VIEW,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    stream = storage.open_stream(doc.storage_key)
    DocumentService(db, storage).record_view(
        document=doc,
        actor_id=current_user.id,
        effective_permission=effective_permission,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    headers = {
        **_PRIVATE_DELIVERY_HEADERS,
        "Content-Disposition": f"inline; filename*=UTF-8''{quote(doc.original_filename, safe='')}",
    }
    return StreamingResponse(stream, media_type=doc.content_type, headers=headers)


@router.get("/{document_id}/download")
def download_document(
    document_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: StorageBackend = Depends(get_storage_backend),
) -> StreamingResponse:
    """Stream private document as attachment only for DOWNLOAD/owner/admin after live DB authorization."""
    doc, effective_permission = AuthorizationService(db).authorize_with_permission(
        user=current_user,
        document_id=document_id,
        operation=DocumentOperation.DOWNLOAD,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    stream = storage.open_stream(doc.storage_key)
    DocumentService(db, storage).record_download(
        document=doc,
        actor_id=current_user.id,
        effective_permission=effective_permission,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    headers = {
        **_PRIVATE_DELIVERY_HEADERS,
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(doc.original_filename, safe='')}",
    }
    return StreamingResponse(stream, media_type=doc.content_type, headers=headers)


@router.get("/{document_id}/shares", response_model=list[ShareDetailResponse])
def list_document_shares(
    document_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ShareDetailResponse]:
    """List shares for a document (owner or authorized admin only)."""
    AuthorizationService(db).authorize_document_access(
        user=current_user,
        document_id=document_id,
        operation=DocumentOperation.SHARE,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    shares = SharingService(db).list_for_document(document_id)
    result: list[ShareDetailResponse] = []
    for share in shares:
        base = ShareResponse.model_validate(share).model_dump()
        result.append(
            ShareDetailResponse(
                **base,
                recipient_email=share.recipient.email,
                recipient_name=share.recipient.full_name,
            )
        )
    return result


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
    """Grant an explicit VIEW or DOWNLOAD permission (owner or authorized admin only)."""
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


@router.patch("/{document_id}/shares/{share_id}", response_model=ShareResponse)
def update_document_share(
    document_id: uuid.UUID,
    share_id: uuid.UUID,
    payload: ShareUpdateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    _session: UserSession = Depends(verify_csrf),
    db: Session = Depends(get_db),
) -> ShareResponse:
    """Update an active share's permission or expiration (owner or authorized admin only)."""
    AuthorizationService(db).authorize_document_access(
        user=current_user,
        document_id=document_id,
        operation=DocumentOperation.SHARE,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    share = SharingService(db).update_permission(
        document_id=document_id,
        share_id=share_id,
        updated_by_id=current_user.id,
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
    """Revoke a share immediately while preserving its historical record (owner/admin only)."""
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
