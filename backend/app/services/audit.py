"""Dịch vụ ghi nhật ký bảo mật vào bảng audit_logs.

Thuộc sở hữu: TV3 (nhánh feat/tv3-docs-audit).
"""

from sqlalchemy.orm import Session

from app.models import AuditLog
from app.utils.time import utcnow


def _fit(value: str | None, column: str) -> str | None:
    """Cắt chuỗi theo độ dài cột. SQLite không tự chặn, mà IP, User-Agent và username
    là dữ liệu client gửi lên nên có thể dài tùy ý."""
    if value is None:
        return None
    return value[: AuditLog.__table__.c[column].type.length]


def write_audit_log(
    db: Session,
    action: str,
    status: str,
    severity: str,
    ip_address: str,
    user_agent: str,
    user_id: int | None = None,
    username: str | None = None,
    target: str | None = None,
    detail: str | None = None,
) -> None:
    """Ghi một bản ghi truy vết (giờ UTC) trong giao dịch hiện tại của ``db``.

    Hàm KHÔNG commit: nơi gọi phải ``db.commit()``, kể cả ở nhánh từ chối, và phải commit
    TRƯỚC khi ném HTTPException. Commit ở đây sẽ làm hỏng ``with db.begin()`` của
    ``/auth/refresh`` (TV2), và khiến nhật ký tách rời khỏi hành động mà nó mô tả.

    CẤM truyền mật khẩu, ``totp_secret``, mã OTP hoặc refresh token gốc vào ``detail``.
    """
    db.add(
        AuditLog(
            user_id=user_id,
            username=_fit(username, "username"),
            action=action,
            target=_fit(target, "target"),
            status=status,
            severity=severity,
            ip_address=_fit(ip_address, "ip_address"),
            user_agent=_fit(user_agent, "user_agent"),
            detail=detail,
            created_at=utcnow(),
        )
    )
    db.flush()  # sai status/severity hoặc khóa ngoại thì báo lỗi ngay tại đây
