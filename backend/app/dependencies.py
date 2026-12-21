"""Dependencies xác thực & phân quyền dùng chung (STUB — khóa chữ ký từ Ngày 1).

TV1 tạo khung chữ ký hàm theo Mục 5.
TV2 sở hữu và viết ruột logic trong nhánh feat/tv2-session-authz.
"""

import logging

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Document, User, UserSession
from app.schemas import ErrorCode

logger = logging.getLogger(__name__)


def get_current_session_user(
    request: Request,
    db: Session = Depends(get_db),
) -> tuple[User, UserSession]:
    """Xác minh Bearer JWT và kiểm tra session.is_active == True trong DB.

    TODO (TV2):
    - Trích xuất Bearer token từ header Authorization.
    - Giải mã/xác minh JWT HS256 (hết hạn -> 401 TOKEN_EXPIRED).
    - Truy vấn User và UserSession; bắt buộc kiểm tra session.is_active == True
      (nếu đã thu hồi / reuse detected -> 401 SESSION_REVOKED).
    - Cập nhật session.last_seen_at.
    """
    logger.info(
        "[STUB] get_current_session_user called: path=%s, db=%s",
        request.url.path,
        type(db).__name__,
    )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail={
            "error_code": ErrorCode.SESSION_REVOKED.value,
            "message": "Chưa triển khai get_current_session_user (stub TV2)",
        },
    )


def check_doc_access(user: User, doc: Document) -> bool:
    """Kiểm tra quyền truy cập tài liệu theo RBAC + ABAC.

    TODO (TV2):
    - PUBLIC: mọi user đã xác thực đều xem được.
    - INTERNAL: cùng department hoặc role == ADMIN.
    - CONFIDENTIAL: chỉ MANAGER cùng department hoặc role == ADMIN.
    """
    logger.info(
        "[STUB] check_doc_access called: user=%s, doc_id=%s",
        getattr(user, "username", None),
        getattr(doc, "id", None),
    )
    # Fail-closed mặc định trong khi chờ TV2 triển khai
    return False


def require_step_up(session: UserSession, request: Request) -> None:
    """Bắt buộc xác thực nâng cao (Step-up OTP) nếu chưa thỏa TTL hoặc đổi ngữ cảnh.

    TODO (TV2):
    - Lấy IP theo ưu tiên: request.headers.get("X-Demo-IP") or request.client.host (Mục 7).
    - Kiểm tra đổi ngữ cảnh IP / User-Agent hoặc tài liệu CONFIDENTIAL.
    - Kiểm tra (now - session.step_up_verified_at) <= STEP_UP_TTL_SECONDS (180s).
    - Nếu không thỏa -> ném HTTPException(403, {"error_code": "STEP_UP_REQUIRED", "message": "..."}).
    """
    logger.info(
        "[STUB] require_step_up called: session_id=%s, path=%s",
        getattr(session, "id", None),
        request.url.path,
    )
    pass
