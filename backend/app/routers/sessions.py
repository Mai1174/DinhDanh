"""API quản lý phiên và vòng đời refresh token."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.dependencies import get_current_session_user
from app.models import RefreshToken, User, UserSession
from app.schemas import ErrorCode, MessageResponse, RefreshResponse, SessionOut
from app.services.audit import write_audit_log
from app.services.auth_service import hash_refresh_token, set_refresh_cookie
from app.services.token_service import (
    REFRESH_COOKIE_NAME, REFRESH_COOKIE_PATH, revoke_sessions, rotate_refresh_token,
)
from app.utils.request import get_client_ip, get_user_agent

router = APIRouter(prefix="/api", tags=["sessions"])


def _audit(db: Session, request: Request, user: User, sid: str,
           action: str, status: str, severity: str) -> None:
    write_audit_log(
        db=db, action=action, status=status, severity=severity,
        user_id=user.id, username=user.username, target=sid,
        ip_address=get_client_ip(request), user_agent=get_user_agent(request),
    )


def _clear_cookie(response: Response) -> None:
    response.delete_cookie(
        REFRESH_COOKIE_NAME, path=REFRESH_COOKIE_PATH,
        httponly=True, secure=settings.COOKIE_SECURE, samesite="strict",
    )


def _refresh_error(code: ErrorCode) -> JSONResponse:
    messages = {
        ErrorCode.TOKEN_EXPIRED: "Mã làm mới không hợp lệ hoặc đã hết hạn.",
        ErrorCode.SESSION_REVOKED: "Phiên đăng nhập đã bị thu hồi.",
        ErrorCode.TOKEN_REUSE_DETECTED: "Phát hiện dùng lại mã làm mới. Đã thu hồi mọi phiên.",
    }
    response = JSONResponse(
        status_code=401, content={"error_code": code.value, "message": messages[code]},
    )
    _clear_cookie(response)
    return response


@router.post("/auth/refresh", response_model=RefreshResponse)
def refresh(request: Request, response: Response, db: Session = Depends(get_db)):
    raw = request.cookies.get(REFRESH_COOKIE_NAME)
    if not raw:
        return _refresh_error(ErrorCode.TOKEN_EXPIRED)

    # SQLite: tuần tự hóa từ trước lúc đọc để hai yêu cầu không cùng xoay một token.
    with db.begin():
        db.execute(text("BEGIN IMMEDIATE"))
        result = rotate_refresh_token(db, raw)
        if isinstance(result, ErrorCode):
            if result == ErrorCode.TOKEN_REUSE_DETECTED:
                old = db.scalars(select(RefreshToken).where(
                    RefreshToken.token_hash == hash_refresh_token(raw)
                )).one()
                _audit(db, request, old.user, old.session_id,
                       result.value, "ALERT", "CRITICAL")
            return _refresh_error(result)
        access, replacement = result
    set_refresh_cookie(response, replacement)
    return RefreshResponse(access_token=access)


@router.post("/auth/logout")
def logout(
    request: Request, response: Response, db: Session = Depends(get_db),
    current: tuple[User, UserSession] = Depends(get_current_session_user),
) -> MessageResponse:
    user, session = current
    # Chỉ thu hồi phiên xác định bởi JWT, kể cả khi cookie đã hết hạn.
    revoke_sessions(db, user.id, session.id)
    _audit(db, request, user, session.id, "LOGOUT", "SUCCESS", "INFO")
    db.commit()
    _clear_cookie(response)
    return MessageResponse(message="Đã đăng xuất.")


@router.get("/sessions")
def list_sessions(
    all_sessions: bool = Query(False, alias="all"),
    db: Session = Depends(get_db),
    current: tuple[User, UserSession] = Depends(get_current_session_user),
) -> list[SessionOut]:
    user, session = current
    if all_sessions and user.role != "ADMIN":
        raise HTTPException(403, {
            "error_code": ErrorCode.FORBIDDEN.value,
            "message": "Chỉ quản trị viên được xem phiên của mọi người.",
        })
    query = select(UserSession, User.username).join(User).where(
        UserSession.is_active.is_(True)
    )
    if not all_sessions:
        query = query.where(UserSession.user_id == user.id)
    rows = db.execute(query.order_by(UserSession.last_seen_at.desc()))
    output = []
    for row, username in rows:
        item = SessionOut.model_validate(row)
        item.is_current = row.id == session.id
        item.username = username if all_sessions else None
        output.append(item)
    return output


@router.delete("/sessions/{sid}")
def delete_session(
    sid: str, request: Request, db: Session = Depends(get_db),
    current: tuple[User, UserSession] = Depends(get_current_session_user),
) -> MessageResponse:
    user, _ = current
    target = db.get(UserSession, sid)
    if target is None or (user.role != "ADMIN" and target.user_id != user.id):
        _audit(db, request, user, sid, "IDOR_OR_FORBIDDEN", "DENIED", "CRITICAL")
        db.commit()
        raise HTTPException(403, {
            "error_code": ErrorCode.FORBIDDEN.value,
            "message": "Không thể thu hồi phiên này.",
        })
    revoke_sessions(db, target.user_id, sid)
    _audit(db, request, user, sid, "SESSION_REVOKED", "SUCCESS", "WARN")
    db.commit()
    return MessageResponse(message="Đã thu hồi phiên đăng nhập.")
