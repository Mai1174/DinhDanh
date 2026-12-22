"""Lược đồ Cơ sở dữ liệu SQLAlchemy 2.0 (KHÓA CỨNG snake_case theo Mục 4).

Thuộc sở hữu: TV1 (Tech Lead). Không tự ý đổi tên bảng/cột.

LƯU Ý CHO AI & TV2/TV3 (SQLite DateTime):
  SQLite không lưu múi giờ nên các cột DateTime (expires_at, locked_until,
  step_up_verified_at, created_at, last_seen_at) khi đọc từ ORM có thể là
  datetime naive. BẮT BUỘC import `utcnow, ensure_utc` từ `app.utils.time` và
  bọc `ensure_utc(dt)` trước khi trừ hoặc so sánh với `utcnow()`.
  Xem thêm bảng đính chính mới nhất tại `AGENTS.md` và `PROJECT_SPEC.md`.
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.utils.time import utcnow

__all__ = [
    "User",
    "UserSession",
    "RefreshToken",
    "Document",
    "AuditLog",
    "IpLoginAttempt",
    "utcnow",
]


def _new_uuid() -> str:
    return str(uuid.uuid4())


class User(Base):
    """Bảng users: thông tin tài khoản, phân quyền RBAC/ABAC, 2FA và chống brute-force."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "role IN ('STAFF', 'MANAGER', 'ADMIN')",
            name="ck_users_role",
        ),
        CheckConstraint(
            "department IN ('SALES', 'IT_SEC')",
            name="ck_users_department",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True, index=True)
    username: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False)
    department: Mapped[str] = mapped_column(String(20), nullable=False)
    totp_secret: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_2fa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    sessions: Mapped[list["UserSession"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    refresh_tokens: Mapped[list["RefreshToken"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    audit_logs: Mapped[list["AuditLog"]] = relationship(back_populates="user")


class UserSession(Base):
    """Bảng sessions: quản lý phiên đăng nhập theo ngữ cảnh (IP, User-Agent, Step-up)."""

    __tablename__ = "sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    user_agent: Mapped[str] = mapped_column(String(512), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    step_up_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    user: Mapped["User"] = relationship(back_populates="sessions")
    refresh_tokens: Mapped[list["RefreshToken"]] = relationship(
        back_populates="session", cascade="all, delete-orphan"
    )


class RefreshToken(Base):
    """Bảng refresh_tokens: hỗ trợ Refresh Token Rotation và Reuse Detection."""

    __tablename__ = "refresh_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    session_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_family_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    is_revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    replaced_by_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    user: Mapped["User"] = relationship(back_populates="refresh_tokens")
    session: Mapped["UserSession"] = relationship(back_populates="refresh_tokens")


class Document(Base):
    """Bảng documents: tài liệu nội bộ phân loại theo mức bảo mật và đơn vị."""

    __tablename__ = "documents"
    __table_args__ = (
        CheckConstraint(
            "classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL')",
            name="ck_documents_classification",
        ),
        CheckConstraint(
            "department IN ('ALL', 'SALES', 'IT_SEC')",
            name="ck_documents_department",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    classification: Mapped[str] = mapped_column(String(20), nullable=False)
    department: Mapped[str] = mapped_column(String(20), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )


class AuditLog(Base):
    """Bảng audit_logs: truy vết bảo mật toàn bộ hành động nhạy cảm."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('SUCCESS', 'DENIED', 'ALERT')",
            name="ck_audit_logs_status",
        ),
        CheckConstraint(
            "severity IN ('INFO', 'WARN', 'CRITICAL')",
            name="ck_audit_logs_severity",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True, index=True)
    user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    username: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    target: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    user_agent: Mapped[str] = mapped_column(String(512), nullable=False)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )

    user: Mapped["User | None"] = relationship(back_populates="audit_logs")


class IpLoginAttempt(Base):
    """Bảng ip_login_attempts: bộ đếm đăng nhập sai và khóa tạm theo IP nguồn."""

    __tablename__ = "ip_login_attempts"

    ip_address: Mapped[str] = mapped_column(String(64), primary_key=True)
    failed_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )
