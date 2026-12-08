from fastapi import APIRouter, Depends

from app.dependencies.auth import require_admin
from app.models.user import User

router = APIRouter(prefix="/admin", tags=["admin"])


@router.get("/status")
def admin_status(admin_user: User = Depends(require_admin)) -> dict[str, str]:
    """Verify administrator role enforcement."""
    return {"status": "authorized", "admin_email": admin_user.email}
