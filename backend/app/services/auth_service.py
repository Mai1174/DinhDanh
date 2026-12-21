"""Auth service: Argon2id, TOTP 2FA, Rate Limit và hỗ trợ phát hành phiên/JWT đăng nhập.

Thuộc sở hữu: TV1 (nhánh feat/tv1-auth).
Chỉ sử dụng thư viện khóa cứng ở Mục 2: argon2-cffi, pyotp, qrcode[pil], PyJWT.
"""

import base64
import hashlib
import io
import secrets
import threading
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pyotp
import qrcode
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Request, Response
from sqlalchemy.orm import Session

from app.config import settings
from app.models import RefreshToken, User, UserSession

# Argon2id rõ ràng (Type.ID)
_password_hasher = PasswordHasher(type=Type.ID)
# Hash giả để chống timing attack dò tên đăng nhập khi user không tồn tại
_DUMMY_PASSWORD_HASH = _password_hasher.hash("dummy-timing-protection-secret")

# Bộ đếm chống brute-force theo (username, ip) và theo ip toàn cục (in-memory, không cần Redis)
_lock = threading.Lock()
_pair_failures: dict[tuple[str, str], tuple[int, datetime | None]] = {}
_ip_failures: dict[str, tuple[int, datetime | None]] = {}

# Ngưỡng khóa toàn IP cao hơn một chút để demo khóa 1 tài khoản trên localhost (127.0.0.1)
# không vô tình khóa luôn tài khoản admin cùng IP.
_GLOBAL_IP_MULTIPLIER = 3

REFRESH_COOKIE_NAME = "refresh_token"
REFRESH_COOKIE_PATH = "/api/auth"


# --- Thời gian & Ngữ cảnh Request ---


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


def get_client_ip(request: Request) -> str:
    """Lấy IP theo thứ tự ưu tiên X-Demo-IP -> request.client.host (Mục 7)."""
    demo_ip = request.headers.get("X-Demo-IP")
    if demo_ip and demo_ip.strip():
        return demo_ip.strip()[:64]
    if request.client and request.client.host:
        return request.client.host[:64]
    return "unknown"


def get_user_agent(request: Request) -> str:
    """Lấy chuỗi User-Agent an toàn (cắt tối đa 512 ký tự theo lược đồ DB)."""
    return (request.headers.get("user-agent") or "unknown")[:512]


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
    """Xác minh mã TOTP 6 số (cho phép lệch ±1 khung 30s giữa điện thoại và server)."""
    if not secret or not otp_code:
        return False
    code = otp_code.strip()
    if not (len(code) == 6 and code.isdigit()):
        return False
    totp = pyotp.TOTP(secret)
    return bool(totp.verify(code, valid_window=1))


# --- Rate Limit & Brute-force Lockout (User + IP) ---


def _is_entry_locked(
    store: dict,
    key,
    now: datetime,
) -> bool:
    entry = store.get(key)
    if not entry:
        return False
    _count, locked_until = entry
    if locked_until is not None:
        if locked_until > now:
            return True
        # Hết thời gian khóa -> dọn sạch để thử lại bình thường
        del store[key]
    return False


def _record_entry_failure(
    store: dict,
    key,
    now: datetime,
    max_attempts: int,
) -> bool:
    count, locked_until = store.get(key, (0, None))
    if locked_until is not None and locked_until <= now:
        count = 0
        locked_until = None
    count += 1
    if count >= max_attempts:
        locked_until = now + timedelta(minutes=settings.LOCKOUT_MINUTES)
        store[key] = (count, locked_until)
        return True
    store[key] = (count, locked_until)
    return False


def is_user_locked(user: User, now: datetime) -> bool:
    """Kiểm tra khóa tài khoản trong DB; tự mở khóa và reset đếm nếu đã hết hạn."""
    locked_until = ensure_utc(user.locked_until)
    if locked_until is None:
        return False
    if locked_until > now:
        return True
    user.locked_until = None
    user.failed_login_attempts = 0
    return False


def record_failed_user_attempt(user: User, now: datetime) -> bool:
    """Tăng failed_login_attempts; trả True nếu vừa kích hoạt khóa tài khoản."""
    user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
    if user.failed_login_attempts >= settings.MAX_FAILED_LOGIN_ATTEMPTS:
        user.locked_until = now + timedelta(minutes=settings.LOCKOUT_MINUTES)
        return True
    return False


def reset_failed_user_attempts(user: User) -> None:
    """Xóa bộ đếm sai và trạng thái khóa sau khi đăng nhập thành công."""
    user.failed_login_attempts = 0
    user.locked_until = None


def is_ip_or_pair_locked(username: str, ip_address: str, now: datetime) -> bool:
    """Kiểm tra xem cặp (username, ip) hoặc toàn IP có đang bị khóa hay không."""
    pair_key = (username.lower(), ip_address)
    with _lock:
        return _is_entry_locked(_pair_failures, pair_key, now) or _is_entry_locked(
            _ip_failures, ip_address, now
        )


def record_failed_ip_attempts(username: str, ip_address: str, now: datetime) -> bool:
    """Ghi nhận lỗi theo (username, ip) và toàn IP; trả True nếu chạm ngưỡng khóa."""
    pair_key = (username.lower(), ip_address)
    with _lock:
        pair_locked = _record_entry_failure(
            _pair_failures,
            pair_key,
            now,
            settings.MAX_FAILED_LOGIN_ATTEMPTS,
        )
        ip_locked = _record_entry_failure(
            _ip_failures,
            ip_address,
            now,
            settings.MAX_FAILED_LOGIN_ATTEMPTS * _GLOBAL_IP_MULTIPLIER,
        )
    return pair_locked or ip_locked


def reset_failed_ip_attempts(username: str, ip_address: str) -> None:
    """Đặt lại bộ đếm theo cặp (username, ip) khi đăng nhập thành công."""
    pair_key = (username.lower(), ip_address)
    with _lock:
        _pair_failures.pop(pair_key, None)


def clear_rate_limit_state() -> None:
    """Chỉ dùng cho kiểm thử tự động cục bộ."""
    with _lock:
        _pair_failures.clear()
        _ip_failures.clear()


# --- Phát hành Session, Access JWT & Refresh Token Cookie ---
# Lưu ý tích hợp: TV2 sở hữu services/token_service.py (chưa merge ở nhánh này).
# Helper dưới đây tuân thủ đúng lược đồ bảng sessions, refresh_tokens (SHA-256 hex),
# JWT HS256 và thuộc tính cookie Mục 5 để nhánh feat/tv1-auth hoạt động hoàn chỉnh ngay;
# khi merge PR TV2 vào dev có thể thay thẳng bằng hàm tạo phiên của token_service.py.


def create_temp_2fa_token(user: User, now: datetime) -> str:
    """Sinh temp_token ngắn hạn (5 phút) khi user cần nhập mã TOTP lúc đăng nhập."""
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "type": "2fa_temp",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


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
    """Tạo UserSession (step_up_verified_at=None), RefreshToken (hash SHA-256) và Access JWT.

    Cố ý giữ step_up_verified_at=None khi đăng nhập mới để khi mở tài liệu CONFIDENTIAL
    luôn kích hoạt Step-up OTP đúng kịch bản Demo Mục 8.
    """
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
