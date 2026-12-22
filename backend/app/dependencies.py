"""Xác thực phiên và phân quyền tài liệu dùng chung."""

import jwt
from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import Document, User, UserSession
from app.schemas import ErrorCode
from app.utils.request import get_client_ip, get_user_agent
from app.utils.time import ensure_utc, utcnow


def get_current_session_user(
    request: Request,
    db: Session = Depends(get_db),
) -> tuple[User, UserSession]:
    parts = request.headers.get("Authorization", "").split()
    invalid = HTTPException(401, {
        "error_code": ErrorCode.INVALID_CREDENTIALS.value,
        "message": "Thiếu hoặc sai mã truy cập.",
    })
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise invalid
    try:
        claims = jwt.decode(
            parts[1], settings.JWT_SECRET, algorithms=["HS256"],
            options={"require": ["sub", "sid", "type", "iat", "exp"]},
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, {
            "error_code": ErrorCode.TOKEN_EXPIRED.value,
            "message": "Mã truy cập đã hết hạn.",
        }) from None
    except (jwt.InvalidTokenError, ValueError, TypeError, OverflowError):
        raise invalid from None

    sid = claims["sid"]
    if claims["type"] != "access" or not isinstance(sid, str) or not sid:
        raise invalid

    # Lấy quyền hiện tại từ DB, kể cả khi JWT còn hạn.
    session = db.scalar(select(UserSession).where(
        UserSession.id == sid, UserSession.is_active.is_(True)
    ))
    if session is None or session.user is None:
        raise HTTPException(401, {
            "error_code": ErrorCode.SESSION_REVOKED.value,
            "message": "Phiên đăng nhập không còn hiệu lực.",
        })
    if claims["sub"] != str(session.user_id):
        raise invalid

    session.last_seen_at = utcnow()
    db.commit()
    return session.user, session


def check_doc_access(user: User, doc: Document) -> bool:
    same_department = user.department == doc.department
    if doc.classification == "PUBLIC":
        return True
    if doc.classification == "INTERNAL":
        return user.role == "ADMIN" or same_department
    if doc.classification == "CONFIDENTIAL":
        return user.role == "ADMIN" or (user.role == "MANAGER" and same_department)
    return False


def require_step_up(session: UserSession, request: Request, doc: Document) -> None:
    changed = (get_client_ip(request) != session.ip_address
               or get_user_agent(request) != session.user_agent)
    if not changed:
        if doc.classification != "CONFIDENTIAL":
            return
        verified = ensure_utc(session.step_up_verified_at)
        if verified is not None:
            age = (utcnow() - verified).total_seconds()
            if 0 <= age <= settings.STEP_UP_TTL_SECONDS:
                return
    raise HTTPException(403, {
        "error_code": ErrorCode.STEP_UP_REQUIRED.value,
        "message": "Cần xác thực lại bằng OTP để truy cập tài liệu.",
    })
