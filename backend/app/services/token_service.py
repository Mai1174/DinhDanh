"""Token service: JWT, Refresh Rotation, Reuse Detection, RBAC+ABAC.

Thuộc sở hữu: TV2 (nhánh feat/tv2-session-authz).
TV1 tạo chữ ký stub dùng chung; TV2 viết ruột logic.
"""

from sqlalchemy.orm import Session

from app.models import User, UserSession


def create_session_and_tokens(
    db: Session,
    user: User,
    ip_address: str,
    user_agent: str,
) -> tuple[UserSession, str, str]:
    """Tạo UserSession mới, ký Access JWT ngắn hạn và tạo Refresh Token (lưu SHA-256).

    Trả về (session, access_token, raw_refresh_token).
    TODO (TV2): Triển khai logic đầy đủ.
    """
    raise NotImplementedError("TODO (TV2): implement create_session_and_tokens")
