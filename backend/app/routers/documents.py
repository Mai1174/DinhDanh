"""Router tài liệu nội bộ (/api/documents).

Thuộc sở hữu: TV3 (nhánh feat/tv3-docs-audit).
Endpoints theo Mục 5:
- GET /api/documents
- GET /api/documents/{id}
"""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import check_doc_access, get_current_session_user, require_step_up
from app.models import Document, User, UserSession
from app.schemas import (
    AuditSeverity,
    AuditStatus,
    DocumentDetailOut,
    DocumentMetaOut,
    ErrorCode,
)
from app.services.audit import write_audit_log
from app.utils.request import get_client_ip, get_user_agent
from app.utils.time import ensure_utc

router = APIRouter(prefix="/api/documents", tags=["documents"])

SQLITE_MAX_INT = 2**63 - 1


def _log(
    db: Session,
    request: Request,
    user: User,
    doc: Document,
    action: str,
    status: AuditStatus,
    severity: AuditSeverity,
) -> None:
    write_audit_log(
        db=db,
        action=action,
        status=status.value,
        severity=severity.value,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        user_id=user.id,
        username=user.username,
        target=f"document:{doc.id}",
        detail=f"classification={doc.classification}, department={doc.department}",
    )
    db.commit()


@router.get("", response_model=list[DocumentMetaOut])
def list_documents(
    db: Session = Depends(get_db),
    _current: tuple[User, UserSession] = Depends(get_current_session_user),
):
    """Danh mục tài liệu, chỉ gồm metadata. Cột content không được đọc khỏi DB."""
    return db.execute(
        select(
            Document.id, Document.title, Document.classification, Document.department
        ).order_by(Document.id)
    ).all()


@router.get("/{doc_id}", response_model=DocumentDetailOut)
def get_document(
    doc_id: Annotated[int, Path(ge=1, le=SQLITE_MAX_INT)],
    request: Request,
    db: Session = Depends(get_db),
    current: tuple[User, UserSession] = Depends(get_current_session_user),
) -> DocumentDetailOut:
    """Thứ tự bắt buộc: tồn tại (404) -> RBAC+ABAC (403 FORBIDDEN) -> Step-up -> nội dung."""
    user, session = current

    doc = db.get(Document, doc_id)
    if doc is None:
        # Danh sách error_code khóa cứng không có mã riêng cho 404;
        # main.py cũng ánh xạ 404 sang VALIDATION_ERROR.
        raise HTTPException(404, {
            "error_code": ErrorCode.VALIDATION_ERROR.value,
            "message": "Không tìm thấy tài liệu",
        })

    if not check_doc_access(user, doc):
        _log(db, request, user, doc,
             "IDOR_OR_FORBIDDEN", AuditStatus.DENIED, AuditSeverity.CRITICAL)
        raise HTTPException(403, {
            "error_code": ErrorCode.FORBIDDEN.value,
            "message": "Bạn không đủ thẩm quyền xem tài liệu này",
        })

    try:
        require_step_up(session, request, doc)
    except HTTPException:
        _log(db, request, user, doc,
             "STEP_UP_CHALLENGE", AuditStatus.DENIED, AuditSeverity.WARN)
        raise

    # Ghi nhật ký trước khi trả nội dung: ghi lỗi thì không ai đọc được tài liệu.
    _log(db, request, user, doc, "DOC_ACCESS", AuditStatus.SUCCESS, AuditSeverity.INFO)

    result = DocumentDetailOut.model_validate(doc)
    result.created_at = ensure_utc(result.created_at)
    return result
