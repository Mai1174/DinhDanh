"""Router nhật ký bảo mật (/api/audit-logs).

Thuộc sở hữu: TV3 (nhánh feat/tv3-docs-audit).
Endpoints theo Mục 5:
- GET /api/audit-logs
"""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_session_user
from app.models import AuditLog, User, UserSession
from app.schemas import AuditLogOut, AuditSeverity, AuditStatus, ErrorCode, Role
from app.services.audit import write_audit_log
from app.utils.request import get_client_ip, get_user_agent
from app.utils.time import ensure_utc

router = APIRouter(prefix="/api/audit-logs", tags=["audit"])

SQLITE_MAX_INT = 2**63 - 1


def require_admin(
    request: Request,
    db: Session = Depends(get_db),
    current: tuple[User, UserSession] = Depends(get_current_session_user),
) -> User:
    """Chỉ ADMIN được đi tiếp. Là dependency để chạy trước bước kiểm tra tham số lọc,
    nhờ vậy lần truy cập trái phép nào cũng bị ghi lại, kể cả khi gửi tham số sai."""
    user, _session = current
    if user.role != Role.ADMIN.value:
        write_audit_log(
            db=db,
            action="UNAUTHORIZED_AUDIT_ACCESS",
            status=AuditStatus.DENIED.value,
            severity=AuditSeverity.CRITICAL.value,
            ip_address=get_client_ip(request),
            user_agent=get_user_agent(request),
            user_id=user.id,
            username=user.username,
            target="audit_logs",
            detail=f"role={user.role}",
        )
        db.commit()
        raise HTTPException(403, {
            "error_code": ErrorCode.FORBIDDEN.value,
            "message": "Chỉ quản trị viên được xem nhật ký kiểm toán",
        })
    return user


@router.get("", response_model=list[AuditLogOut])
def list_audit_logs(
    _admin: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
    severity: AuditSeverity | None = None,
    action: str | None = None,
    username: str | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
    offset: Annotated[int, Query(ge=0, le=SQLITE_MAX_INT)] = 0,
) -> list[AuditLogOut]:
    """Nhật ký mới nhất trước. ``action`` khớp chính xác, ``username`` khớp một phần."""
    query = select(AuditLog)
    if severity is not None:
        query = query.where(AuditLog.severity == severity.value)
    if action:
        query = query.where(AuditLog.action == action)
    if username:
        query = query.where(AuditLog.username.icontains(username, autoescape=True))
    query = query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())

    logs = []
    for row in db.scalars(query.limit(limit).offset(offset)):
        item = AuditLogOut.model_validate(row)
        item.created_at = ensure_utc(item.created_at)
        logs.append(item)
    return logs
