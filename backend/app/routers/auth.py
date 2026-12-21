"""Router xác thực & 2FA (/api/auth).

Thuộc sở hữu: TV1 (nhánh feat/tv1-auth).
Endpoints TV1 triển khai theo Mục 5:
- POST /api/auth/register
- POST /api/auth/login
- POST /api/auth/2fa/setup
- POST /api/auth/2fa/verify
- POST /api/auth/step-up

(POST /api/auth/refresh & POST /api/auth/logout: TV2 sở hữu và triển khai ở nhánh feat/tv2-session-authz)
"""

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.dependencies import get_client_ip, get_current_session_user
from app.models import User, UserSession
from app.schemas import (
    AuditSeverity,
    AuditStatus,
    ErrorCode,
    LoginRequest,
    LoginRequires2FAResponse,
    LoginResponse,
    LoginSuccessResponse,
    OTPCodeRequest,
    RegisterRequest,
    StepUpResponse,
    TwoFASetupResponse,
    TwoFAVerifyResponse,
    UserOut,
)
from app.services import auth_service
from app.services.audit import write_audit_log

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _raise_error(http_status: int, error_code: ErrorCode, message: str) -> None:
    """Ném HTTPException theo định dạng lỗi khóa cứng {error_code, message} (Mục 5)."""
    raise HTTPException(
        status_code=http_status,
        detail={"error_code": error_code.value, "message": message},
    )


@router.post(
    "/register",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
)
def register(
    body: RegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> UserOut:
    """Đăng ký tài khoản mới: băm mật khẩu Argon2id và ghi log USER_REGISTER (INFO)."""
    ip_address = get_client_ip(request)
    user_agent = auth_service.get_user_agent(request)
    username = body.username.strip()

    if not username:
        write_audit_log(
            db=db,
            action="USER_REGISTER",
            status=AuditStatus.DENIED.value,
            severity=AuditSeverity.WARN.value,
            ip_address=ip_address,
            user_agent=user_agent,
            username=body.username,
            target="username:empty",
            detail="Tên đăng nhập trống",
        )
        db.commit()
        _raise_error(
            status.HTTP_400_BAD_REQUEST,
            ErrorCode.INVALID_CREDENTIALS,
            "Tên đăng nhập không được để trống",
        )

    existing = db.scalar(select(User).where(User.username == username))
    if existing is not None:
        write_audit_log(
            db=db,
            action="USER_REGISTER",
            status=AuditStatus.DENIED.value,
            severity=AuditSeverity.WARN.value,
            ip_address=ip_address,
            user_agent=user_agent,
            username=username,
            target=f"username:{username}",
            detail="Tên đăng nhập đã tồn tại",
        )
        db.commit()
        _raise_error(
            status.HTTP_409_CONFLICT,
            ErrorCode.FORBIDDEN,
            "Tên đăng nhập đã tồn tại",
        )

    user = User(
        username=username,
        password_hash=auth_service.hash_password(body.password),
        role=body.role.value,
        department=body.department.value,
        totp_secret=None,
        is_2fa_enabled=False,
        failed_login_attempts=0,
        locked_until=None,
    )
    db.add(user)

    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        write_audit_log(
            db=db,
            action="USER_REGISTER",
            status=AuditStatus.DENIED.value,
            severity=AuditSeverity.WARN.value,
            ip_address=ip_address,
            user_agent=user_agent,
            username=username,
            target=f"username:{username}",
            detail="Tên đăng nhập đã tồn tại (IntegrityError)",
        )
        db.commit()
        _raise_error(
            status.HTTP_409_CONFLICT,
            ErrorCode.FORBIDDEN,
            "Tên đăng nhập đã tồn tại",
        )

    write_audit_log(
        db=db,
        action="USER_REGISTER",
        status=AuditStatus.SUCCESS.value,
        severity=AuditSeverity.INFO.value,
        ip_address=ip_address,
        user_agent=user_agent,
        user_id=user.id,
        username=user.username,
        target=f"user:{user.id}",
        detail=f"role={user.role}, department={user.department}",
    )
    db.commit()
    db.refresh(user)
    return UserOut.model_validate(user)


@router.post("/login", response_model=LoginResponse)
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> LoginResponse:
    """Đăng nhập: chống brute-force theo user & IP, kiểm tra 2FA TOTP, cấp phiên + JWT + cookie."""
    ip_address = get_client_ip(request)
    user_agent = auth_service.get_user_agent(request)
    now = auth_service.utcnow()
    username = body.username.strip()

    user = db.scalar(select(User).where(User.username == username))

    # 1. Kiểm tra khóa tài khoản / khóa IP trước khi kiểm tra mật khẩu
    pair_or_ip_locked = auth_service.is_ip_or_pair_locked(username, ip_address, now)
    user_locked = user is not None and auth_service.is_user_locked(user, now)
    if pair_or_ip_locked or user_locked:
        write_audit_log(
            db=db,
            action="ACCOUNT_LOCKED",
            status=AuditStatus.DENIED.value,
            severity=AuditSeverity.WARN.value,
            ip_address=ip_address,
            user_agent=user_agent,
            user_id=user.id if user is not None else None,
            username=username,
            target=f"user:{user.id}" if user is not None else f"username:{username}",
            detail="Tài khoản hoặc IP đang bị tạm khóa do nhập sai nhiều lần",
        )
        db.commit()
        _raise_error(
            status.HTTP_429_TOO_MANY_REQUESTS,
            ErrorCode.ACCOUNT_LOCKED,
            f"Tài khoản đang bị tạm khóa. Vui lòng thử lại sau {settings.LOCKOUT_MINUTES} phút",
        )

    # 2. Xác minh mật khẩu (Argon2id)
    if user is None:
        auth_service.verify_dummy_password(body.password)
        password_valid = False
    else:
        password_valid = auth_service.verify_password(user.password_hash, body.password)

    if not password_valid or user is None:
        ip_locked = auth_service.record_failed_ip_attempts(username, ip_address, now)
        user_locked_now = (
            auth_service.record_failed_user_attempt(user, now)
            if user is not None
            else False
        )
        if ip_locked or user_locked_now:
            write_audit_log(
                db=db,
                action="ACCOUNT_LOCKED",
                status=AuditStatus.DENIED.value,
                severity=AuditSeverity.WARN.value,
                ip_address=ip_address,
                user_agent=user_agent,
                user_id=user.id if user is not None else None,
                username=username,
                target=f"user:{user.id}" if user is not None else f"username:{username}",
                detail=f"Khóa {settings.LOCKOUT_MINUTES} phút sau {settings.MAX_FAILED_LOGIN_ATTEMPTS} lần đăng nhập sai",
            )
            db.commit()
            _raise_error(
                status.HTTP_429_TOO_MANY_REQUESTS,
                ErrorCode.ACCOUNT_LOCKED,
                f"Nhập sai quá {settings.MAX_FAILED_LOGIN_ATTEMPTS} lần. Tài khoản đã bị khóa {settings.LOCKOUT_MINUTES} phút",
            )

        write_audit_log(
            db=db,
            action="LOGIN_FAILED",
            status=AuditStatus.DENIED.value,
            severity=AuditSeverity.WARN.value,
            ip_address=ip_address,
            user_agent=user_agent,
            user_id=user.id if user is not None else None,
            username=username,
            target=f"user:{user.id}" if user is not None else f"username:{username}",
            detail=(
                f"Sai mật khẩu (lần {user.failed_login_attempts}/{settings.MAX_FAILED_LOGIN_ATTEMPTS})"
                if user is not None
                else "Tài khoản không tồn tại hoặc sai mật khẩu"
            ),
        )
        db.commit()
        _raise_error(
            status.HTTP_401_UNAUTHORIZED,
            ErrorCode.INVALID_CREDENTIALS,
            "Tên đăng nhập hoặc mật khẩu không đúng",
        )

    # 3. Nếu đã bật 2FA: thiếu otp_code -> 200 {"requires_2fa": true} (không tăng đếm sai, chưa cấp token)
    if user.is_2fa_enabled:
        if not body.otp_code or not body.otp_code.strip():
            db.commit()
            return LoginRequires2FAResponse(requires_2fa=True)

        if not auth_service.verify_totp(user.totp_secret, body.otp_code):
            ip_locked = auth_service.record_failed_ip_attempts(username, ip_address, now)
            user_locked_now = auth_service.record_failed_user_attempt(user, now)
            if ip_locked or user_locked_now:
                write_audit_log(
                    db=db,
                    action="ACCOUNT_LOCKED",
                    status=AuditStatus.DENIED.value,
                    severity=AuditSeverity.WARN.value,
                    ip_address=ip_address,
                    user_agent=user_agent,
                    user_id=user.id,
                    username=user.username,
                    target=f"user:{user.id}",
                    detail=f"Khóa {settings.LOCKOUT_MINUTES} phút do nhập sai OTP quá ngưỡng",
                )
                db.commit()
                _raise_error(
                    status.HTTP_429_TOO_MANY_REQUESTS,
                    ErrorCode.ACCOUNT_LOCKED,
                    f"Nhập sai quá {settings.MAX_FAILED_LOGIN_ATTEMPTS} lần. Tài khoản đã bị khóa {settings.LOCKOUT_MINUTES} phút",
                )

            write_audit_log(
                db=db,
                action="LOGIN_FAILED",
                status=AuditStatus.DENIED.value,
                severity=AuditSeverity.WARN.value,
                ip_address=ip_address,
                user_agent=user_agent,
                user_id=user.id,
                username=user.username,
                target=f"user:{user.id}",
                detail="Mã OTP đăng nhập không hợp lệ",
            )
            db.commit()
            _raise_error(
                status.HTTP_401_UNAUTHORIZED,
                ErrorCode.INVALID_TOTP,
                "Mã OTP không hợp lệ hoặc đã hết hạn",
            )

    # 4. Đăng nhập thành công: reset bộ đếm lỗi, tạo session + JWT + cookie refresh_token
    auth_service.reset_failed_user_attempts(user)
    auth_service.reset_failed_ip_attempts(username, ip_address)

    session, access_token, raw_refresh_token = auth_service.issue_session_and_tokens(
        db=db,
        user=user,
        ip_address=ip_address,
        user_agent=user_agent,
        now=now,
    )
    auth_service.set_refresh_cookie(response, raw_refresh_token)

    write_audit_log(
        db=db,
        action="LOGIN_SUCCESS",
        status=AuditStatus.SUCCESS.value,
        severity=AuditSeverity.INFO.value,
        ip_address=ip_address,
        user_agent=user_agent,
        user_id=user.id,
        username=user.username,
        target=f"session:{session.id}",
        detail=f"2fa_enabled={user.is_2fa_enabled}",
    )
    db.commit()
    db.refresh(user)

    return LoginSuccessResponse(
        access_token=access_token,
        token_type="bearer",
        user=UserOut.model_validate(user),
    )


@router.post("/2fa/setup", response_model=TwoFASetupResponse)
def setup_2fa(
    request: Request,
    current: tuple[User, UserSession] = Depends(get_current_session_user),
    db: Session = Depends(get_db),
) -> TwoFASetupResponse:
    """Sinh totp_secret mới và ảnh QR Base64 để quét bằng Google Authenticator."""
    user, session = current
    ip_address = get_client_ip(request)
    user_agent = auth_service.get_user_agent(request)

    secret = auth_service.generate_totp_secret()
    user.totp_secret = secret
    user.is_2fa_enabled = False

    provisioning_uri = auth_service.get_totp_provisioning_uri(secret, user.username)
    qr_base64 = auth_service.generate_qr_base64(provisioning_uri)

    write_audit_log(
        db=db,
        action="2FA_SETUP",
        status=AuditStatus.SUCCESS.value,
        severity=AuditSeverity.INFO.value,
        ip_address=ip_address,
        user_agent=user_agent,
        user_id=user.id,
        username=user.username,
        target=f"session:{session.id}",
        detail="Đã sinh khóa bí mật TOTP mới chờ xác minh",
    )
    db.commit()

    return TwoFASetupResponse(secret=secret, qr_base64=qr_base64)


@router.post("/2fa/verify", response_model=TwoFAVerifyResponse)
def verify_2fa(
    body: OTPCodeRequest,
    request: Request,
    current: tuple[User, UserSession] = Depends(get_current_session_user),
    db: Session = Depends(get_db),
) -> TwoFAVerifyResponse:
    """Xác minh OTP hợp lệ và bật is_2fa_enabled=True, ghi log 2FA_ENABLED (INFO)."""
    user, _session = current
    ip_address = get_client_ip(request)
    user_agent = auth_service.get_user_agent(request)

    if not user.totp_secret:
        write_audit_log(
            db=db,
            action="2FA_VERIFY_FAILED",
            status=AuditStatus.DENIED.value,
            severity=AuditSeverity.WARN.value,
            ip_address=ip_address,
            user_agent=user_agent,
            user_id=user.id,
            username=user.username,
            target=f"user:{user.id}",
            detail="Chưa khởi tạo 2FA trước khi xác minh",
        )
        db.commit()
        _raise_error(
            status.HTTP_400_BAD_REQUEST,
            ErrorCode.INVALID_TOTP,
            "Chưa khởi tạo 2FA. Vui lòng gọi /api/auth/2fa/setup trước",
        )

    if not auth_service.verify_totp(user.totp_secret, body.otp_code):
        write_audit_log(
            db=db,
            action="2FA_VERIFY_FAILED",
            status=AuditStatus.DENIED.value,
            severity=AuditSeverity.WARN.value,
            ip_address=ip_address,
            user_agent=user_agent,
            user_id=user.id,
            username=user.username,
            target=f"user:{user.id}",
            detail="Mã OTP xác minh kích hoạt 2FA không hợp lệ",
        )
        db.commit()
        _raise_error(
            status.HTTP_401_UNAUTHORIZED,
            ErrorCode.INVALID_TOTP,
            "Mã OTP không hợp lệ hoặc đã hết hạn",
        )

    user.is_2fa_enabled = True
    write_audit_log(
        db=db,
        action="2FA_ENABLED",
        status=AuditStatus.SUCCESS.value,
        severity=AuditSeverity.INFO.value,
        ip_address=ip_address,
        user_agent=user_agent,
        user_id=user.id,
        username=user.username,
        target=f"user:{user.id}",
        detail="Đã kích hoạt xác thực hai lớp (TOTP)",
    )
    db.commit()

    return TwoFAVerifyResponse(
        is_2fa_enabled=True,
        message="Đã bật xác thực 2 lớp (2FA) thành công",
    )


@router.post("/step-up", response_model=StepUpResponse)
def step_up(
    body: OTPCodeRequest,
    request: Request,
    current: tuple[User, UserSession] = Depends(get_current_session_user),
    db: Session = Depends(get_db),
) -> StepUpResponse:
    """Xác minh OTP nâng cao -> cập nhật step_up_verified_at, ip_address và user_agent của phiên."""
    user, session = current
    ip_address = get_client_ip(request)
    user_agent = auth_service.get_user_agent(request)
    now = auth_service.utcnow()

    if not user.is_2fa_enabled or not user.totp_secret:
        write_audit_log(
            db=db,
            action="STEP_UP_FAILED",
            status=AuditStatus.DENIED.value,
            severity=AuditSeverity.WARN.value,
            ip_address=ip_address,
            user_agent=user_agent,
            user_id=user.id,
            username=user.username,
            target=f"session:{session.id}",
            detail="Người dùng chưa bật 2FA khi yêu cầu xác thực step-up",
        )
        db.commit()
        _raise_error(
            status.HTTP_403_FORBIDDEN,
            ErrorCode.FORBIDDEN,
            "Bạn cần bật xác thực 2 lớp (2FA) trước khi xác thực nâng cao để mở tài liệu Mật",
        )

    if not auth_service.verify_totp(user.totp_secret, body.otp_code):
        write_audit_log(
            db=db,
            action="STEP_UP_FAILED",
            status=AuditStatus.DENIED.value,
            severity=AuditSeverity.WARN.value,
            ip_address=ip_address,
            user_agent=user_agent,
            user_id=user.id,
            username=user.username,
            target=f"session:{session.id}",
            detail="Mã OTP step-up không hợp lệ",
        )
        db.commit()
        _raise_error(
            status.HTTP_401_UNAUTHORIZED,
            ErrorCode.INVALID_TOTP,
            "Mã OTP xác thực nâng cao không hợp lệ hoặc đã hết hạn",
        )

    # Vá lỗi vòng lặp vô hạn khi đổi ngữ cảnh: cập nhật luôn ip_address & user_agent hiện tại
    session.step_up_verified_at = now
    session.ip_address = ip_address
    session.user_agent = user_agent
    session.last_seen_at = now

    write_audit_log(
        db=db,
        action="STEP_UP_SUCCESS",
        status=AuditStatus.SUCCESS.value,
        severity=AuditSeverity.INFO.value,
        ip_address=ip_address,
        user_agent=user_agent,
        user_id=user.id,
        username=user.username,
        target=f"session:{session.id}",
        detail=f"expires_in_seconds={settings.STEP_UP_TTL_SECONDS}",
    )
    db.commit()

    return StepUpResponse(
        step_up_verified_at=now,
        expires_in_seconds=settings.STEP_UP_TTL_SECONDS,
        message="Xác thực nâng cao (Step-up) thành công",
    )
