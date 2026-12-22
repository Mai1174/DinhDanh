"""Pydantic v2 Schemas & Hợp đồng API (KHÓA CỨNG theo Mục 4 & Mục 5).

Thuộc sở hữu: TV1 (Tech Lead). Không tự ý đổi tên trường hoặc error_code.

LƯU Ý CHO AI & TV2–TV6 (Cập nhật mới nhất, ghi đè PDF cũ — xem AGENTS.md):
  - Chỉ dùng đúng 10 mã trong `ErrorCode` (đã gồm VALIDATION_ERROR & INTERNAL_SERVER_ERROR).
  - `SessionOut` đã có sẵn `is_current: bool = False` và `username: str | None = None`:
    TV2 nhớ điền 2 trường này ở `GET /api/sessions` để khớp `SessionsPage.jsx` của TV5.
  - Dùng `422` (số nguyên) thay cho `status.HTTP_422_UNPROCESSABLE_ENTITY` (đã deprecated).
"""

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


# --- Enums khóa cứng (Mục 4 & Mục 5) ---


class ErrorCode(str, Enum):
    """Danh sách error_code khóa cứng (Mục 5.1). Không tự thêm mã ngoài danh sách này."""

    INVALID_CREDENTIALS = "INVALID_CREDENTIALS"      # 401
    ACCOUNT_LOCKED = "ACCOUNT_LOCKED"                # 429
    INVALID_TOTP = "INVALID_TOTP"                    # 401
    TOKEN_EXPIRED = "TOKEN_EXPIRED"                  # 401
    SESSION_REVOKED = "SESSION_REVOKED"              # 401
    TOKEN_REUSE_DETECTED = "TOKEN_REUSE_DETECTED"    # 401
    STEP_UP_REQUIRED = "STEP_UP_REQUIRED"            # 403
    FORBIDDEN = "FORBIDDEN"                          # 403
    VALIDATION_ERROR = "VALIDATION_ERROR"            # 422
    INTERNAL_SERVER_ERROR = "INTERNAL_SERVER_ERROR"  # 500


class Role(str, Enum):
    STAFF = "STAFF"
    MANAGER = "MANAGER"
    ADMIN = "ADMIN"


class UserDepartment(str, Enum):
    SALES = "SALES"
    IT_SEC = "IT_SEC"


class DocumentDepartment(str, Enum):
    ALL = "ALL"
    SALES = "SALES"
    IT_SEC = "IT_SEC"


class Classification(str, Enum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"


class AuditStatus(str, Enum):
    SUCCESS = "SUCCESS"
    DENIED = "DENIED"
    ALERT = "ALERT"


class AuditSeverity(str, Enum):
    INFO = "INFO"
    WARN = "WARN"
    CRITICAL = "CRITICAL"


# --- Unified Error & Generic Responses ---


class ErrorResponse(BaseModel):
    """Định dạng lỗi thống nhất cho mọi lỗi 4xx/5xx (Mục 5)."""

    error_code: ErrorCode
    message: str


class MessageResponse(BaseModel):
    message: str


# --- Auth & 2FA Schemas ---


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=100)
    password: str = Field(..., min_length=6, max_length=128)
    role: Role
    department: UserDepartment


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    role: Role
    department: UserDepartment
    is_2fa_enabled: bool
    created_at: datetime


class LoginRequest(BaseModel):
    username: str
    password: str
    otp_code: str | None = None


class LoginRequires2FAResponse(BaseModel):
    requires_2fa: Literal[True] = True


class LoginSuccessResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


LoginResponse = LoginSuccessResponse | LoginRequires2FAResponse


class TwoFASetupResponse(BaseModel):
    secret: str
    qr_base64: str


class OTPCodeRequest(BaseModel):
    otp_code: str = Field(..., min_length=6, max_length=8)


class TwoFAVerifyResponse(BaseModel):
    is_2fa_enabled: bool
    message: str


class StepUpResponse(BaseModel):
    step_up_verified_at: datetime
    expires_in_seconds: int
    message: str


class RefreshResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


# --- Session Schemas ---


class SessionOut(BaseModel):
    """Một phiên đăng nhập trả về cho ``GET /api/sessions``.

    Hai trường bổ sung (chỉ có giá trị khi dùng ``model_construct`` ở router TV2,
    giá trị mặc định an toàn khi dựng từ ORM):

    - ``is_current``: phiên đang gửi request hiện tại. TV5 dùng cờ này để tô sáng
      dòng "Phiên hiện tại"; nếu thiếu, UI so sánh ``s.id`` với ``sid`` trong JWT.
    - ``username``: chỉ điền khi ``?all=true`` (ADMIN xem phiên toàn hệ thống).
      Với phiên của chính mình, ``user_id`` là đủ.
    """

    model_config = ConfigDict(from_attributes=True)

    id: str
    user_id: int
    username: str | None = None
    ip_address: str
    user_agent: str
    is_active: bool
    is_current: bool = False
    step_up_verified_at: datetime | None = None
    created_at: datetime
    last_seen_at: datetime


# --- Document Schemas ---


class DocumentMetaOut(BaseModel):
    """Metadata danh sách tài liệu (GET /api/documents, chưa trả content)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    classification: Classification
    department: DocumentDepartment


class DocumentDetailOut(DocumentMetaOut):
    """Chi tiết tài liệu (GET /api/documents/{id})."""

    content: str
    created_at: datetime


# --- Audit Log Schemas ---


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int | None = None
    username: str | None = None
    action: str
    target: str | None = None
    status: AuditStatus
    severity: AuditSeverity
    ip_address: str
    user_agent: str
    detail: str | None = None
    created_at: datetime
