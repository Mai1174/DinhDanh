"""Auth service: Argon2id, TOTP 2FA, Rate Limit (DB: users & ip_login_attempts), phiên/JWT đăng nhập.

Thuộc sở hữu: TV1 (nhánh feat/tv1-auth).
Chỉ sử dụng thư viện khóa cứng ở Mục 2: argon2-cffi, pyotp, qrcode[pil], PyJWT.
"""

import base64
import hashlib
import io
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pyotp
import qrcode
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Response
from sqlalchemy.orm import Session

from app.config import settings
from app.models import IPLoginAttempt, RefreshToken, User, UserSession

# Argon2id rõ ràng (Type.ID)
_password_hasher = PasswordHasher(type=Type.ID)
# Hash giả để chống timing attack dò tên đăng nhập khi user không tồn tại
_DUMMY_PASSWORD_HASH = _password_hasher.hash("dummy-timing-protection-secret")

REFRESH_COOKIE_NAME = "refresh_token"
REFRESH_COOKIE_PATH = "/api/auth"


# --- Thời gian UTC ---


def utcnow() -> datetime:
    """Trả về thời điểm UTC hiện tại (timezone-aware)."""
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime | None) -> datetime | None:
    """Chuẩn hóa datetime đọc từ SQLite (có thể naive) sang UTC timezone-aware."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


# --- Argon2id Password Hashing ---


def hash_password(password: str) -> str:
    """Băm mật khẩu bằng Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Xác minh mật khẩu với hash Argon2id."""
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def verify_dummy_password(password: str) -> None:
    """Chạy xác minh giả để cân bằng thời gian khi username không tồn tại."""
    verify_password(_DUMMY_PASSWORD_HASH, password)


# --- TOTP 2FA & QR Base64 ---


def generate_totp_secret() -> str:
    """Sinh khóa bí mật TOTP Base32 mới."""
    return pyotp.random_base32()


def get_totp_provisioning_uri(
    secret: str,
    username: str,
    issuer: str = "Mini-IAM Portal",
) -> str:
    """Sinh URI chuẩn otpauth:// cho Google Authenticator."""
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def generate_qr_base64(provisioning_uri: str) -> str:
    """Sinh ảnh QR PNG mã hóa Base64 dạng data URI để FE gắn thẳng vào <img src>."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=4,
    )
    qr.add_data(provisioning_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def verify_totp(secret: str | None, otp_code: str | None) -> bool:
    """Xác minh mã TOTP 6 số (valid_window=1; không chặn phát lại trong 30s cho pytest liền mạch)."""
    if not secret or not otp_code:
        return False
    code = otp_code.strip()
    if not (len(code) == 6 and code.isdigit()):
        return False
    totp = pyotp.TOTP(secret)
    return bool(totp.verify(code, valid_window=1))


# --- Rate Limit & Khóa cứng Lockout (DB: users OR ip_login_attempts) ---


def is_user_locked(user: User, now: datetime) -> bool:
    """Kiểm tra khóa tài khoản trong bảng users; tự mở khóa và reset đếm nếu hết hạn."""
    locked_until = ensure_utc(user.locked_until)
    if locked_until is None:
        return False
    if locked_until > now:
        return True
    user.locked_until = None
    user.failed_login_attempts = 0
    return False


def record_failed_user_attempt(user: User, now: datetime) -> bool:
    """Tăng users.failed_login_attempts; trả True nếu vừa kích hoạt khóa 5 phút."""
    user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
    if user.failed_login_attempts >= settings.MAX_FAILED_LOGIN_ATTEMPTS:
        user.locked_until = now + timedelta(minutes=settings.LOCKOUT_MINUTES)
        return True
    return False


def reset_failed_user_attempts(user: User) -> None:
    """Reset bộ đếm sai và locked_until của user về 0/None."""
    user.failed_login_attempts = 0
    user.locked_until = None


def is_ip_locked(db: Session, ip_address: str, now: datetime) -> bool:
    """Kiểm tra khóa theo IP trong bảng ip_login_attempts; tự mở khóa nếu hết hạn."""
    record = db.get(IPLoginAttempt, ip_address)
    if record is None:
        return False
    locked_until = ensure_utc(record.locked_until)
    if locked_until is None:
        return False
    if locked_until > now:
        return True
    record.locked_until = None
    record.failed_attempts = 0
    record.updated_at = now
    return False


def record_failed_ip_attempt(db: Session, ip_address: str, now: datetime) -> bool:
    """Tăng ip_login_attempts.failed_attempts; trả True nếu vừa kích hoạt khóa 5 phút."""
    record = db.get(IPLoginAttempt, ip_address)
    if record is None:
        record = IPLoginAttempt(
            ip_address=ip_address,
            failed_attempts=0,
            locked_until=None,
            updated_at=now,
        )
        db.add(record)
    else:
        locked_until = ensure_utc(record.locked_until)
        if locked_until is not None and locked_until <= now:
            record.failed_attempts = 0
            record.locked_until = None

    record.failed_attempts = (record.failed_attempts or 0) + 1
    record.updated_at = now
    if record.failed_attempts >= settings.MAX_FAILED_LOGIN_ATTEMPTS:
        record.locked_until = now + timedelta(minutes=settings.LOCKOUT_MINUTES)
        return True
    return False


def reset_failed_ip_attempts(db: Session, ip_address: str) -> None:
    """Reset bộ đếm sai và locked_until của IP về 0/None khi đăng nhập thành công."""
    record = db.get(IPLoginAttempt, ip_address)
    if record is not None:
        record.failed_attempts = 0
        record.locked_until = None
        record.updated_at = utcnow()


# --- Phát hành Session, Access JWT & Refresh Token Cookie ---
# Lưu ý tích hợp: TV2 sở hữu services/token_service.py (chưa merge ở nhánh này).
# Helper dưới đây tuân thủ đúng lược đồ bảng sessions, refresh_tokens (SHA-256 hex),
# JWT HS256 và thuộc tính cookie Mục 5; khi merge PR TV2 có thể thay bằng hàm của token_service.py.


def create_access_token(user: User, session_id: str, now: datetime) -> str:
    """Sinh Access JWT HS256 gắn chặt với session_id (sid)."""
    payload = {
        "sub": str(user.id),
        "sid": session_id,
        "username": user.username,
        "role": user.role,
        "department": user.department,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int(
            (now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)).timestamp()
        ),
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


def hash_refresh_token(raw_token: str) -> str:
    """Băm refresh token bằng SHA-256 hex trước khi lưu vào DB."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def issue_session_and_tokens(
    db: Session,
    user: User,
    ip_address: str,
    user_agent: str,
    now: datetime,
) -> tuple[UserSession, str, str]:
    """Tạo UserSession (step_up_verified_at=None), RefreshToken (hash SHA-256) và Access JWT."""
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

    raw_refresh_token = secrets.token_urlsafe(48)
    refresh_record = RefreshToken(
        id=str(uuid.uuid4()),
        user_id=user.id,
        session_id=session.id,
        token_family_id=str(uuid.uuid4()),
        token_hash=hash_refresh_token(raw_refresh_token),
        is_revoked=False,
        replaced_by_id=None,
        expires_at=now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        created_at=now,
    )
    db.add(refresh_record)
    db.flush()

    access_token = create_access_token(user=user, session_id=session.id, now=now)
    return session, access_token, raw_refresh_token


def set_refresh_cookie(response: Response, raw_refresh_token: str) -> None:
    """Đặt cookie refresh_token đúng chuẩn bảo mật Mục 2 & Mục 5."""
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=raw_refresh_token,
        httponly=True,
        samesite="strict",
        secure=settings.COOKIE_SECURE,
        path=REFRESH_COOKIE_PATH,
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
    )
