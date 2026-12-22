"""Tạo phiên, cấp và xoay vòng token. Router quản lý giao dịch."""

import secrets
import uuid
from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.config import settings
from app.models import RefreshToken, User, UserSession
from app.schemas import ErrorCode
from app.services.auth_service import (
    REFRESH_COOKIE_NAME,
    REFRESH_COOKIE_PATH,
    create_access_token,
    hash_refresh_token,
)
from app.utils.time import ensure_utc, utcnow

__all__ = [
    "revoke_sessions", "rotate_refresh_token",
    "create_session_and_tokens",
    "issue_refresh_token",
    "REFRESH_COOKIE_NAME",
    "REFRESH_COOKIE_PATH",
]


def issue_refresh_token(
    db: Session,
    user: User,
    session: UserSession,
    *,
    token_family_id: str | None = None,
    replaced_by_id: str | None = None,
) -> tuple[RefreshToken, str]:
    """Sinh một Refresh Token mới, lưu hash SHA-256 và trả ``(record, raw_token)``.

    Dùng chung cho lần đăng nhập đầu tiên (``token_family_id=None`` -> sinh mới)
    và cho bước rotate ở ``POST /api/auth/refresh`` (truyền ``token_family_id``
    của token cũ để giữ nguyên họ token).

    Không ``commit()`` — gọi bên ngoài tự quyết định.
    """
    now = utcnow()
    raw_token = secrets.token_urlsafe(48)
    record = RefreshToken(
        id=str(uuid.uuid4()),
        user_id=user.id,
        session_id=session.id,
        token_family_id=token_family_id or str(uuid.uuid4()),
        token_hash=hash_refresh_token(raw_token),
        is_revoked=False,
        replaced_by_id=replaced_by_id,
        expires_at=now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        created_at=now,
    )
    db.add(record)
    db.flush()
    return record, raw_token


def create_session_and_tokens(
    db: Session,
    user: User,
    ip_address: str,
    user_agent: str,
) -> tuple[UserSession, str, str]:
    """Tạo UserSession mới, ký Access JWT ngắn hạn và tạo Refresh Token (lưu SHA-256).

    Trả về ``(session, access_token, raw_refresh_token)``.

    Thứ tự bắt buộc: tạo ``UserSession`` -> ``flush()`` để có ``session.id`` ->
    tạo ``RefreshToken`` gắn ``session_id`` -> ký Access JWT mang ``sid``.
    """
    now = utcnow()

    session = UserSession(
        id=str(uuid.uuid4()),
        user_id=user.id,
        ip_address=ip_address,
        user_agent=user_agent,
        is_active=True,
        step_up_verified_at=None,
        created_at=now,
        last_seen_at=now,
    )
    db.add(session)
    db.flush()

    _record, raw_refresh_token = issue_refresh_token(db, user, session)
    access_token = create_access_token(user=user, session_id=session.id, now=now)

    return session, access_token, raw_refresh_token


def revoke_sessions(db: Session, user_id: int, sid: str | None = None) -> None:
    """Thu hồi một phiên hoặc toàn bộ phiên của chính chủ khi phát hiện reuse."""
    sessions = update(UserSession).where(UserSession.user_id == user_id)
    tokens = update(RefreshToken).where(RefreshToken.user_id == user_id)
    if sid is not None:
        sessions = sessions.where(UserSession.id == sid)
        tokens = tokens.where(RefreshToken.session_id == sid)
    db.execute(sessions.values(is_active=False))
    db.execute(tokens.values(is_revoked=True))


def rotate_refresh_token(
    db: Session, raw: str
) -> tuple[str, str] | ErrorCode:
    """Chỉ gọi trong giao dịch đã khóa ghi SQLite. Không tạo phiên mới."""
    token = db.scalar(select(RefreshToken).where(
        RefreshToken.token_hash == hash_refresh_token(raw)
    ))
    now = utcnow()
    if token is None or ensure_utc(token.expires_at) < now:
        return ErrorCode.TOKEN_EXPIRED
    session = token.session
    if not session or not session.is_active or session.user_id != token.user_id:
        return ErrorCode.SESSION_REVOKED
    if token.is_revoked:
        revoke_sessions(db, token.user_id)
        return ErrorCode.TOKEN_REUSE_DETECTED
    token.is_revoked = True
    replacement, new_raw = issue_refresh_token(
        db, token.user, session, token_family_id=token.token_family_id
    )
    token.replaced_by_id = replacement.id
    session.last_seen_at = now
    return create_access_token(token.user, session.id, now), new_raw
