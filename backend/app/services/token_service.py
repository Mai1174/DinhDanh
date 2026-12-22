"""Token service: JWT, Refresh Rotation, Reuse Detection, RBAC+ABAC.

Thuộc sở hữu: TV2 (nhánh feat/tv2-session-authz).

SEAM TÍCH HỢP (TV1)
-------------------
``create_session_and_tokens`` là **điểm nối duy nhất** giữa tầng auth của TV1 và
vòng đời token của TV2. ``POST /api/auth/login`` (routers/auth.py) và
``POST /api/auth/refresh`` (routers/sessions.py) BẮT BUỘC gọi hàm trong module
này, không tự dựng ``UserSession``/``RefreshToken`` ở nơi khác — nếu không sẽ tồn
tại hai nguồn phát token song song và Reuse Detection của TV2 sẽ bỏ sót.

TV1 đã cài đặt sẵn bản chạy được để hệ thống không bị ``NotImplementedError``
trước khi TV2 vào. TV2 chỉ cần **thay thân hàm**, giữ nguyên chữ ký, ba giá trị
trả về và các bất biến sau:

- ``session`` phải ``db.add()`` + ``db.flush()`` để có ``session.id`` trước khi
  tạo ``RefreshToken`` (FK ``refresh_tokens.session_id``).
- Chỉ lưu ``token_hash = SHA-256(raw_refresh_token)`` dạng hex; **không** lưu raw.
- ``token_family_id`` mới cho mỗi lần đăng nhập; khi rotate phải **giữ nguyên**
  ``token_family_id`` cũ để Reuse Detection truy vết đúng họ token.
- Không ``commit()`` trong hai hàm này — router quyết định ranh giới transaction.
"""

import secrets
import uuid
from datetime import timedelta

from sqlalchemy.orm import Session

from app.config import settings
from app.models import RefreshToken, User, UserSession
from app.services.auth_service import (
    REFRESH_COOKIE_NAME,
    REFRESH_COOKIE_PATH,
    create_access_token,
    hash_refresh_token,
)
from app.utils.time import utcnow

__all__ = [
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
