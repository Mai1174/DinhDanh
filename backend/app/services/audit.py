"""Dịch vụ ghi nhật ký bảo mật (Audit Log) — STUB khóa chữ ký từ Ngày 1.

TV1 tạo khung chữ ký hàm theo Mục 5.
TV3 sở hữu và viết ruột logic lưu vào bảng audit_logs trong nhánh feat/tv3-docs-audit.
"""

import logging

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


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
    """Ghi một bản ghi truy vết bảo mật vào bảng audit_logs.

    TODO (TV3): Tạo bản ghi AuditLog và lưu vào DB qua `db`.
    """
    logger.info(
        "[STUB] write_audit_log: action=%s status=%s severity=%s user_id=%s "
        "username=%s target=%s ip=%s ua=%s detail=%s (db=%s)",
        action,
        status,
        severity,
        user_id,
        username,
        target,
        ip_address,
        user_agent,
        detail,
        type(db).__name__,
    )
    pass
