"""Bộ kiểm thử tự động Black-box HTTP E2E cho Mini-IAM & Secure Document Portal.

Thuộc sở hữu: TV6 (nhánh feat/tv6-qa-demo).
Bám sát PROJECT_SPEC.md (bản chốt v3) và TieuChi.pdf:
- Chỉ gọi HTTP tới API thật đang chạy (mặc định http://localhost:8000) qua httpx + pyotp.
- KHÔNG import trực tiếp module từ backend/app (không phụ thuộc PYTHONPATH).

Cách chạy chuẩn (2 Terminal độc lập):
  Terminal 1 (tại <repo>/backend):
      python seed.py --reset
      uvicorn app.main:app --reload
  Terminal 2 (tại <repo>):
      pip install -r tests/requirements-test.txt
      pytest -q tests/test_demo_5_steps.py
"""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx
import pyotp
import pytest

BASE_URL = os.getenv("API_BASE_URL", "http://localhost:8000").rstrip("/")
DEMO_PASSWORD = os.getenv("DEMO_PASSWORD", "Pass@1234")
TIMEOUT_SECONDS = float(os.getenv("API_TIMEOUT_SECONDS", "15.0"))

# Ngữ cảnh cố định cho truongphong trong các kịch bản 2 -> 5
TRUONGPHONG_INIT_IP = "10.10.10.10"
TRUONGPHONG_CHANGED_IP = "10.10.10.99"
TRUONGPHONG_INIT_UA = "MiniIAM-QA-Browser/1.0"
TRUONGPHONG_CHANGED_UA = "Suspicious-Foreign-Browser/9.9"

# IP riêng cho nhanvien & admin để độc lập hoàn toàn với các test brute-force
NHANVIEN_IP = "10.10.20.20"
ADMIN_IP = "10.10.30.30"

# Trạng thái chia sẻ theo trình tự 6 nhóm kịch bản (trên DB sạch sau seed.py --reset)
STATE: dict[str, Any] = {}


# ---------------------------------------------------------------------------
# Helpers dùng chung (Black-box HTTP)
# ---------------------------------------------------------------------------


def _new_client() -> httpx.Client:
    return httpx.Client(base_url=BASE_URL, timeout=TIMEOUT_SECONDS)


def _bearer(token: str, ip: str | None = None, ua: str | None = None) -> dict[str, str]:
    headers: dict[str, str] = {"Authorization": f"Bearer {token}"}
    if ip is not None:
        headers["X-Demo-IP"] = ip
    if ua is not None:
        headers["User-Agent"] = ua
    return headers


def _context_headers(ip: str, ua: str) -> dict[str, str]:
    return {"X-Demo-IP": ip, "User-Agent": ua}


def _assert_error(
    resp: httpx.Response,
    expected_status: int,
    expected_code: str,
) -> dict[str, Any]:
    """Khẳng định lỗi tuân thủ định dạng top-level {"error_code", "message"} (không bọc detail)."""
    assert resp.status_code == expected_status, (
        f"Expected HTTP {expected_status} ({expected_code}) on "
        f"{resp.request.method} {resp.request.url}, "
        f"got {resp.status_code}: {resp.text}"
    )
    data = resp.json()
    assert isinstance(data, dict), f"Error body phải là JSON object, nhận: {data!r}"
    assert "detail" not in data, (
        f"Lỗi không được bọc trong key 'detail' mặc định của FastAPI: {data!r}"
    )
    assert data.get("error_code") == expected_code, (
        f"Expected error_code={expected_code!r}, got {data!r}"
    )
    assert isinstance(data.get("message"), str) and data["message"].strip(), (
        f"Trường 'message' phải là chuỗi không rỗng: {data!r}"
    )
    return data


def _extract_refresh_cookie(resp: httpx.Response) -> tuple[str, str]:
    """Trích (giá trị refresh_token, nguyên dòng header Set-Cookie)."""
    for header in resp.headers.get_list("set-cookie"):
        first_part = header.split(";", 1)[0].strip()
        if first_part.startswith("refresh_token="):
            value = first_part.split("=", 1)[1].strip()
            return value, header
    pytest.fail(
        f"Không tìm thấy cookie 'refresh_token' trong Set-Cookie headers: "
        f"{resp.headers.get_list('set-cookie')!r}"
    )


def _assert_refresh_cookie_security(set_cookie_header: str) -> None:
    """Kiểm tra bắt buộc các thuộc tính bảo mật cookie: HttpOnly, SameSite=Strict, Path=/api/auth."""
    parts = [part.strip().lower() for part in set_cookie_header.split(";")]
    assert "httponly" in parts, f"Cookie thiếu cờ HttpOnly: {set_cookie_header!r}"
    assert "samesite=strict" in parts, (
        f"Cookie thiếu cờ SameSite=Strict: {set_cookie_header!r}"
    )
    assert "path=/api/auth" in parts, (
        f"Cookie phải khóa Path=/api/auth: {set_cookie_header!r}"
    )


def _assert_refresh_cookie_cleared(resp: httpx.Response) -> None:
    """Kiểm tra server đã gửi header xóa cookie refresh_token ở nhánh 401/logout."""
    headers = resp.headers.get_list("set-cookie")
    matched = [
        h for h in headers if h.split(";", 1)[0].strip().startswith("refresh_token=")
    ]
    assert matched, (
        f"Thiếu header Set-Cookie xóa 'refresh_token' ở nhánh {resp.status_code}: {headers!r}"
    )
    raw = matched[-1]
    val = raw.split(";", 1)[0].split("=", 1)[1].strip().strip('"')
    lower = raw.lower()
    assert (val == "") or ("max-age=0" in lower) or ("expires=" in lower), (
        f"Header Set-Cookie chưa xóa refresh_token đúng cách: {raw!r}"
    )


def _extract_items(payload: Any) -> list[dict[str, Any]]:
    """Hỗ trợ response dạng list trực tiếp [...] hoặc object bọc {'items': [...]}."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict) and isinstance(payload.get("items"), list):
        return payload["items"]
    pytest.fail(f"Kỳ vọng JSON list (hoặc object có 'items'), nhận: {payload!r}")


def _totp_now(secret: str) -> str:
    return pyotp.TOTP(secret).now()


def _wrong_totp(secret: str) -> str:
    """Sinh mã 6 chữ số chắc chắn khác cả 3 khung thời gian valid_window=1."""
    totp = pyotp.TOTP(secret)
    now_ts = int(datetime.now().timestamp())
    valid_codes = {
        totp.at(now_ts - 30),
        totp.at(now_ts),
        totp.at(now_ts + 30),
    }
    for candidate in ("000000", "111111", "222222", "999999"):
        if candidate not in valid_codes:
            return candidate
    return "123456"


def _parse_iso_datetime(value: str) -> datetime:
    assert isinstance(value, str) and value.strip(), f"Timestamp không hợp lệ: {value!r}"
    normalized = value.replace("Z", "+00:00")
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


ADMIN_UA = "MiniIAM-Admin-Browser/1.0"


def _login_admin_headers(client: httpx.Client) -> dict[str, str]:
    """Đăng nhập admin bằng IP riêng ADMIN_IP và trả về Authorization + context headers."""
    resp = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": DEMO_PASSWORD},
        headers=_context_headers(ADMIN_IP, ADMIN_UA),
    )
    assert resp.status_code == 200, (
        f"Đăng nhập admin thất bại (đã chạy `python seed.py --reset` chưa?): "
        f"{resp.status_code} {resp.text}"
    )
    token = resp.json().get("access_token")
    assert isinstance(token, str) and token, f"admin login thiếu access_token: {resp.text}"
    return _bearer(token, ADMIN_IP, ADMIN_UA)


# ---------------------------------------------------------------------------
# Kiểm tra kết nối API & chuẩn hóa lỗi 422
# ---------------------------------------------------------------------------


def test_00_health_and_validation_error_format() -> None:
    """API sống ở /api/health, lỗi 422 trả top-level VALIDATION_ERROR và /register chặn ẩn danh."""
    with _new_client() as client:
        try:
            health = client.get("/api/health")
        except httpx.ConnectError as exc:
            pytest.fail(
                f"Không kết nối được Backend tại {BASE_URL}. "
                f"Hãy chạy `python seed.py --reset` và `uvicorn app.main:app --reload` trước. ({exc})"
            )

        assert health.status_code == 200, f"/api/health trả {health.status_code}: {health.text}"
        assert health.json().get("status") == "ok"

        # Gửi body sai schema vào endpoint public /api/auth/login -> phải trả 422 VALIDATION_ERROR
        bad_login = client.post("/api/auth/login", json={})
        _assert_error(bad_login, 422, "VALIDATION_ERROR")

        # POST /api/auth/register chỉ cho ADMIN gọi: không có Bearer token -> 401 INVALID_CREDENTIALS
        unauth_reg = client.post(
            "/api/auth/register",
            json={
                "username": "anon_probe_user",
                "password": DEMO_PASSWORD,
                "role": "STAFF",
                "department": "SALES",
            },
        )
        _assert_error(unauth_reg, 401, "INVALID_CREDENTIALS")


# ---------------------------------------------------------------------------
# Nhóm 1: Brute-force & Lockout (users OR ip_login_attempts)
# ---------------------------------------------------------------------------


def test_01_bruteforce_and_lockout() -> None:
    """Sai 5 lần -> lần 1..5 trả 401 (lần 5 khóa 5 phút + ghi log), lần 6+ trả 429 kể cả đúng mật khẩu."""
    suffix = uuid.uuid4().hex[:8]
    test_user = f"qa_brute_{suffix}"
    brute_ip_1 = f"10.99.{int(suffix[:2], 16) % 250 + 1}.{int(suffix[2:4], 16) % 250 + 1}"
    brute_ip_2 = f"10.98.{int(suffix[4:6], 16) % 250 + 1}.{int(suffix[6:8], 16) % 250 + 1}"
    brute_ua = "MiniIAM-BruteForce-Test/1.0"

    with _new_client() as client:
        # Đăng nhập admin trên ADMIN_IP (tách biệt với brute_ip_1/2) để tạo tài khoản test riêng
        admin_headers = _login_admin_headers(client)

        # Tạo user riêng để không làm khóa các tài khoản seed cho kịch bản 2..6
        reg_resp = client.post(
            "/api/auth/register",
            json={
                "username": test_user,
                "password": DEMO_PASSWORD,
                "role": "STAFF",
                "department": "SALES",
            },
            headers=admin_headers,
        )
        assert reg_resp.status_code == 201, f"Register thất bại: {reg_resp.status_code} {reg_resp.text}"
        reg_data = reg_resp.json()
        assert reg_data["username"] == test_user
        assert reg_data["role"] == "STAFF"
        assert reg_data["department"] == "SALES"
        assert reg_data["is_2fa_enabled"] is False

        # Đăng ký trùng username phải bị từ chối (403 FORBIDDEN theo auth.py v3)
        dup_resp = client.post(
            "/api/auth/register",
            json={
                "username": test_user,
                "password": DEMO_PASSWORD,
                "role": "STAFF",
                "department": "SALES",
            },
            headers=admin_headers,
        )
        _assert_error(dup_resp, 403, "FORBIDDEN")

        # Gửi sai mật khẩu 5 lần liên tiếp: theo v3, lần 1..5 trả 401 INVALID_CREDENTIALS
        # (lần thứ 5 đặt khóa 5 phút cho cả user & IP + ghi log ACCOUNT_LOCKED)
        for attempt in range(1, 6):
            resp = client.post(
                "/api/auth/login",
                json={"username": test_user, "password": f"WrongPass!{attempt}"},
                headers=_context_headers(brute_ip_1, brute_ua),
            )
            _assert_error(resp, 401, "INVALID_CREDENTIALS")

        # Lần thứ 6: kể cả nhập ĐÚNG mật khẩu vẫn phải bị chặn 429 ACCOUNT_LOCKED
        locked_resp = client.post(
            "/api/auth/login",
            json={"username": test_user, "password": DEMO_PASSWORD},
            headers=_context_headers(brute_ip_1, brute_ua),
        )
        _assert_error(locked_resp, 429, "ACCOUNT_LOCKED")

        # Kiểm tra điều kiện OR (1): cùng user đã khóa thử từ IP khác vẫn bị 429 ACCOUNT_LOCKED
        locked_user_other_ip = client.post(
            "/api/auth/login",
            json={"username": test_user, "password": DEMO_PASSWORD},
            headers=_context_headers(brute_ip_2, brute_ua),
        )
        _assert_error(locked_user_other_ip, 429, "ACCOUNT_LOCKED")

        # Kiểm tra điều kiện OR (2): user khác (nhanvien) gửi từ IP đã khóa vẫn bị 429 ACCOUNT_LOCKED
        # (chặn trước khi check mật khẩu nên không làm tăng failed_login_attempts của nhanvien)
        locked_ip_other_user = client.post(
            "/api/auth/login",
            json={"username": "nhanvien", "password": DEMO_PASSWORD},
            headers=_context_headers(brute_ip_1, brute_ua),
        )
        _assert_error(locked_ip_other_user, 429, "ACCOUNT_LOCKED")


# ---------------------------------------------------------------------------
# Nhóm 2: Đăng nhập & Kích hoạt 2FA (TOTP + QR + Cookie bảo mật)
# ---------------------------------------------------------------------------


def test_02_login_and_2fa_setup_verify() -> None:
    """truongphong đăng nhập -> 2fa/setup -> sai OTP (401) -> đúng OTP -> login không OTP (requires_2fa) -> login kèm OTP."""
    headers = _context_headers(TRUONGPHONG_INIT_IP, TRUONGPHONG_INIT_UA)

    with _new_client() as client:
        # 1. Đăng nhập ban đầu (chưa bật 2FA)
        login_resp = client.post(
            "/api/auth/login",
            json={"username": "truongphong", "password": DEMO_PASSWORD},
            headers=headers,
        )
        assert login_resp.status_code == 200, (
            f"Đăng nhập truongphong thất bại (đã chạy `python seed.py --reset` chưa?): "
            f"{login_resp.status_code} {login_resp.text}"
        )
        login_data = login_resp.json()
        assert "access_token" in login_data and login_data["access_token"]
        assert login_data["token_type"] == "bearer"
        assert login_data["user"]["username"] == "truongphong"
        assert login_data["user"]["role"] == "MANAGER"
        assert login_data["user"]["department"] == "SALES"
        assert login_data["user"]["is_2fa_enabled"] is False
        init_at = login_data["access_token"]
        init_rt, init_cookie_hdr = _extract_refresh_cookie(login_resp)
        assert init_rt
        _assert_refresh_cookie_security(init_cookie_hdr)

        # 2. Chưa bật 2FA mà gọi /api/auth/step-up -> phải trả 403 FORBIDDEN
        step_up_before_2fa = client.post(
            "/api/auth/step-up",
            json={"otp_code": "123456"},
            headers=_bearer(init_at, TRUONGPHONG_INIT_IP, TRUONGPHONG_INIT_UA),
        )
        _assert_error(step_up_before_2fa, 403, "FORBIDDEN")

        # 3. Gọi 2fa/setup -> nhận secret và ảnh QR Base64 (is_2fa_enabled vẫn là False)
        setup_resp = client.post(
            "/api/auth/2fa/setup",
            headers=_bearer(init_at, TRUONGPHONG_INIT_IP, TRUONGPHONG_INIT_UA),
        )
        assert setup_resp.status_code == 200, (
            f"2fa/setup thất bại: {setup_resp.status_code} {setup_resp.text}"
        )
        setup_data = setup_resp.json()
        secret = setup_data["secret"]
        qr_base64 = setup_data["qr_base64"]
        assert isinstance(secret, str) and len(secret) >= 16
        assert isinstance(qr_base64, str) and qr_base64.startswith("data:image/png;base64,")

        # 4. Gửi OTP sai tới 2fa/verify -> phải trả 401 INVALID_TOTP và không bật 2FA
        bad_verify = client.post(
            "/api/auth/2fa/verify",
            json={"otp_code": _wrong_totp(secret)},
            headers=_bearer(init_at, TRUONGPHONG_INIT_IP, TRUONGPHONG_INIT_UA),
        )
        _assert_error(bad_verify, 401, "INVALID_TOTP")

        # 5. Sinh OTP hợp lệ bằng pyotp và xác minh 2fa/verify -> 200 is_2fa_enabled=True
        ok_verify = client.post(
            "/api/auth/2fa/verify",
            json={"otp_code": _totp_now(secret)},
            headers=_bearer(init_at, TRUONGPHONG_INIT_IP, TRUONGPHONG_INIT_UA),
        )
        assert ok_verify.status_code == 200, (
            f"2fa/verify thất bại: {ok_verify.status_code} {ok_verify.text}"
        )
        assert ok_verify.json().get("is_2fa_enabled") is True

        # 5b. Sau khi đã bật 2FA, gọi lại 2fa/setup phải bị chặn 403 FORBIDDEN (chống hạ cấp tắt 2FA)
        re_setup = client.post(
            "/api/auth/2fa/setup",
            headers=_bearer(init_at, TRUONGPHONG_INIT_IP, TRUONGPHONG_INIT_UA),
        )
        _assert_error(re_setup, 403, "FORBIDDEN")

        # 6. Đăng nhập lại KHÔNG gửi OTP -> HTTP 200 {"requires_2fa": true}, không cấp token/cookie
        no_otp_login = client.post(
            "/api/auth/login",
            json={"username": "truongphong", "password": DEMO_PASSWORD},
            headers=headers,
        )
        assert no_otp_login.status_code == 200, (
            f"Login thiếu OTP phải trả 200: {no_otp_login.status_code} {no_otp_login.text}"
        )
        no_otp_data = no_otp_login.json()
        assert no_otp_data == {"requires_2fa": True}, (
            f"Kỳ vọng {{'requires_2fa': True}}, nhận: {no_otp_data!r}"
        )
        assert "refresh_token=" not in " ".join(no_otp_login.headers.get_list("set-cookie"))

        # 7. Đăng nhập lại gửi OTP SAI -> 401 INVALID_TOTP
        bad_otp_login = client.post(
            "/api/auth/login",
            json={
                "username": "truongphong",
                "password": DEMO_PASSWORD,
                "otp_code": _wrong_totp(secret),
            },
            headers=headers,
        )
        _assert_error(bad_otp_login, 401, "INVALID_TOTP")

        # 8. Đăng nhập lại kèm OTP ĐÚNG -> 200 + Set-Cookie có HttpOnly, SameSite=Strict, Path=/api/auth
        ok_otp_login = client.post(
            "/api/auth/login",
            json={
                "username": "truongphong",
                "password": DEMO_PASSWORD,
                "otp_code": _totp_now(secret),
            },
            headers=headers,
        )
        assert ok_otp_login.status_code == 200, (
            f"Login kèm OTP thất bại: {ok_otp_login.status_code} {ok_otp_login.text}"
        )
        ok_data = ok_otp_login.json()
        assert ok_data["user"]["is_2fa_enabled"] is True
        at_1 = ok_data["access_token"]
        rt_1, cookie_hdr = _extract_refresh_cookie(ok_otp_login)
        assert rt_1
        _assert_refresh_cookie_security(cookie_hdr)

        STATE["truongphong_secret"] = secret
        STATE["truongphong_at"] = at_1
        STATE["truongphong_rt_1"] = rt_1
        STATE["truongphong_ip"] = TRUONGPHONG_INIT_IP
        STATE["truongphong_ua"] = TRUONGPHONG_INIT_UA


# ---------------------------------------------------------------------------
# Nhóm 3: Step-up Auth (Tài liệu Mật & Đổi ngữ cảnh IP / User-Agent — Cách A)
# ---------------------------------------------------------------------------


def test_03_step_up_auth_confidential_and_context_change() -> None:
    """Mở doc_2 (200), mở doc_3 (403 STEP_UP_REQUIRED) -> step-up -> mở doc_3 (200) -> đổi IP/UA (403) -> step-up mới (200)."""
    at = STATE["truongphong_at"]
    secret = STATE["truongphong_secret"]
    orig_ip = STATE["truongphong_ip"]
    orig_ua = STATE["truongphong_ua"]

    with _new_client() as client:
        # 1. GET /api/documents trả danh sách metadata, TUYỆT ĐỐI không lộ trường content
        list_resp = client.get(
            "/api/documents",
            headers=_bearer(at, orig_ip, orig_ua),
        )
        assert list_resp.status_code == 200, (
            f"GET /api/documents thất bại: {list_resp.status_code} {list_resp.text}"
        )
        docs = _extract_items(list_resp.json())
        assert len(docs) >= 4, f"Cần ít nhất 4 tài liệu seed, nhận {len(docs)}"
        for item in docs:
            assert {"id", "title", "classification", "department"}.issubset(item.keys())
            assert "content" not in item, f"GET /api/documents bị lộ trường 'content': {item!r}"

        # 2. Mở doc_2 (INTERNAL / SALES) -> mở ngay 200 không cần Step-up
        doc2_resp = client.get(
            "/api/documents/2",
            headers=_bearer(at, orig_ip, orig_ua),
        )
        assert doc2_resp.status_code == 200, (
            f"truongphong mở doc_2 thất bại: {doc2_resp.status_code} {doc2_resp.text}"
        )
        assert doc2_resp.json().get("content"), "doc_2 phải trả về trường content"

        # 3. Mở doc_3 (CONFIDENTIAL / SALES) khi chưa Step-up -> 403 STEP_UP_REQUIRED
        doc3_blocked = client.get(
            "/api/documents/3",
            headers=_bearer(at, orig_ip, orig_ua),
        )
        _assert_error(doc3_blocked, 403, "STEP_UP_REQUIRED")

        # 4. Step-up với OTP sai -> 401 INVALID_TOTP
        bad_step_up = client.post(
            "/api/auth/step-up",
            json={"otp_code": _wrong_totp(secret)},
            headers=_bearer(at, orig_ip, orig_ua),
        )
        _assert_error(bad_step_up, 401, "INVALID_TOTP")

        # 5. Step-up với OTP đúng -> 200
        ok_step_up = client.post(
            "/api/auth/step-up",
            json={"otp_code": _totp_now(secret)},
            headers=_bearer(at, orig_ip, orig_ua),
        )
        assert ok_step_up.status_code == 200, (
            f"POST /api/auth/step-up thất bại: {ok_step_up.status_code} {ok_step_up.text}"
        )
        step_up_data = ok_step_up.json()
        _parse_iso_datetime(step_up_data["step_up_verified_at"])
        assert step_up_data["expires_in_seconds"] > 0

        # 6. Đọc lại doc_3 trên đúng ngữ cảnh phiên gốc -> 200 + nội dung đầy đủ
        doc3_ok = client.get(
            "/api/documents/3",
            headers=_bearer(at, orig_ip, orig_ua),
        )
        assert doc3_ok.status_code == 200, (
            f"Mở lại doc_3 sau Step-up thất bại: {doc3_ok.status_code} {doc3_ok.text}"
        )
        assert doc3_ok.json().get("content"), "doc_3 phải trả về trường content sau Step-up"

        # 7. Đổi X-Demo-IP sang 10.10.10.99 đọc doc_2 -> theo Cách A PHẢI bị đòi lại 403 STEP_UP_REQUIRED
        # (không tái sử dụng step_up_verified_at của ngữ cảnh IP cũ)
        doc2_new_ip = client.get(
            "/api/documents/2",
            headers=_bearer(at, TRUONGPHONG_CHANGED_IP, orig_ua),
        )
        _assert_error(doc2_new_ip, 403, "STEP_UP_REQUIRED")

        # 8. Đổi User-Agent sang trình duyệt lạ đọc doc_2 -> PHẢI bị đòi lại 403 STEP_UP_REQUIRED
        doc2_new_ua = client.get(
            "/api/documents/2",
            headers=_bearer(at, orig_ip, TRUONGPHONG_CHANGED_UA),
        )
        _assert_error(doc2_new_ua, 403, "STEP_UP_REQUIRED")

        # 9. Kiểm tra vá lỗi vòng lặp 403 (v3): Step-up thành công từ IP mới 10.10.10.99
        # sẽ cập nhật session.ip_address -> mở lại doc_2 từ 10.10.10.99 trả 200
        step_up_new_ip = client.post(
            "/api/auth/step-up",
            json={"otp_code": _totp_now(secret)},
            headers=_bearer(at, TRUONGPHONG_CHANGED_IP, orig_ua),
        )
        assert step_up_new_ip.status_code == 200, (
            f"Step-up từ IP mới thất bại: {step_up_new_ip.status_code} {step_up_new_ip.text}"
        )
        doc2_after_rebind = client.get(
            "/api/documents/2",
            headers=_bearer(at, TRUONGPHONG_CHANGED_IP, orig_ua),
        )
        assert doc2_after_rebind.status_code == 200, (
            f"Sau khi Step-up ở IP mới vẫn bị kẹt vòng lặp 403: "
            f"{doc2_after_rebind.status_code} {doc2_after_rebind.text}"
        )
        STATE["truongphong_ip"] = TRUONGPHONG_CHANGED_IP


# ---------------------------------------------------------------------------
# Nhóm 4: Đánh cắp phiên (Refresh Token Rotation & Reuse Detection)
# ---------------------------------------------------------------------------


def test_04_token_theft_rotation_and_reuse_detection() -> None:
    """Xoay RT_1 -> RT_2 + AT_2; gửi lại RT_1 -> 401 TOKEN_REUSE_DETECTED; cả AT_2 & RT_2 -> 401 SESSION_REVOKED."""
    rt_1 = STATE["truongphong_rt_1"]
    cur_ip = STATE["truongphong_ip"]
    cur_ua = STATE["truongphong_ua"]

    with _new_client() as client:
        # 1. Thiếu cookie khi gọi /refresh -> 401 TOKEN_EXPIRED
        no_cookie_resp = client.post(
            "/api/auth/refresh",
            headers=_context_headers(cur_ip, cur_ua),
        )
        _assert_error(no_cookie_resp, 401, "TOKEN_EXPIRED")

        # 2. Nạn nhân xoay vòng hợp lệ bằng RT_1 -> nhận AT_2 và RT_2 mới
        refresh_ok = client.post(
            "/api/auth/refresh",
            headers={
                **_context_headers(cur_ip, cur_ua),
                "Cookie": f"refresh_token={rt_1}",
            },
        )
        assert refresh_ok.status_code == 200, (
            f"POST /api/auth/refresh bằng RT_1 thất bại: "
            f"{refresh_ok.status_code} {refresh_ok.text}"
        )
        at_2 = refresh_ok.json()["access_token"]
        assert at_2
        rt_2, rt2_cookie_hdr = _extract_refresh_cookie(refresh_ok)
        assert rt_2 and rt_2 != rt_1, "Refresh Token mới (RT_2) phải khác RT_1"
        _assert_refresh_cookie_security(rt2_cookie_hdr)

        # Kiểm tra AT_2 hoạt động bình thường trước khi bị tấn công
        before_attack = client.get(
            "/api/documents/1",
            headers=_bearer(at_2, cur_ip, cur_ua),
        )
        assert before_attack.status_code == 200, (
            f"AT_2 chưa hoạt động trước khi tấn công: {before_attack.status_code} {before_attack.text}"
        )

        # 3. [ATTACK] Kẻ tấn công gửi lại RT_1 đã dùng vào /api/auth/refresh
        reuse_resp = client.post(
            "/api/auth/refresh",
            headers={
                **_context_headers("198.51.100.77", "Attacker-Postman/1.0"),
                "Cookie": f"refresh_token={rt_1}",
            },
        )
        _assert_error(reuse_resp, 401, "TOKEN_REUSE_DETECTED")
        _assert_refresh_cookie_cleared(reuse_resp)

        # 4. Nạn nhân dùng AT_2 đang cầm -> lập tức bị từ chối với 401 SESSION_REVOKED
        at2_revoked = client.get(
            "/api/documents/1",
            headers=_bearer(at_2, cur_ip, cur_ua),
        )
        _assert_error(at2_revoked, 401, "SESSION_REVOKED")

        # 5. Nạn nhân dùng RT_2 mới nhất gọi /refresh -> PHẢI trả 401 SESSION_REVOKED
        # (không bị trả nhầm thành TOKEN_REUSE_DETECTED nhờ kiểm tra session.is_active trước)
        rt2_revoked = client.post(
            "/api/auth/refresh",
            headers={
                **_context_headers(cur_ip, cur_ua),
                "Cookie": f"refresh_token={rt_2}",
            },
        )
        _assert_error(rt2_revoked, 401, "SESSION_REVOKED")
        _assert_refresh_cookie_cleared(rt2_revoked)


# ---------------------------------------------------------------------------
# Nhóm 5: IDOR & Leo thang đặc quyền (RBAC + ABAC)
# ---------------------------------------------------------------------------


def test_05_idor_and_privilege_escalation() -> None:
    """nhanvien bị chặn 403 FORBIDDEN ở doc_3, doc_4, /audit-logs và DELETE session của truongphong."""
    tp_secret = STATE["truongphong_secret"]

    with _new_client() as client:
        # 1. Đăng nhập lại truongphong (kèm OTP) để có 1 phiên hoạt động mới làm mục tiêu IDOR & Admin revoke
        tp_login = client.post(
            "/api/auth/login",
            json={
                "username": "truongphong",
                "password": DEMO_PASSWORD,
                "otp_code": _totp_now(tp_secret),
            },
            headers=_context_headers(TRUONGPHONG_INIT_IP, TRUONGPHONG_INIT_UA),
        )
        assert tp_login.status_code == 200, (
            f"Đăng nhập lại truongphong thất bại: {tp_login.status_code} {tp_login.text}"
        )
        tp_at = tp_login.json()["access_token"]
        STATE["truongphong_fresh_at"] = tp_at

        # Lấy sid đang hoạt động của truongphong
        tp_sessions_resp = client.get(
            "/api/sessions",
            headers=_bearer(tp_at, TRUONGPHONG_INIT_IP, TRUONGPHONG_INIT_UA),
        )
        assert tp_sessions_resp.status_code == 200, (
            f"GET /api/sessions (truongphong) thất bại: "
            f"{tp_sessions_resp.status_code} {tp_sessions_resp.text}"
        )
        tp_sessions = [
            s for s in _extract_items(tp_sessions_resp.json()) if s.get("is_active") is True
        ]
        assert tp_sessions, "truongphong phải có ít nhất 1 phiên đang hoạt động"
        current_sessions = [s for s in tp_sessions if s.get("is_current") is True]
        assert len(current_sessions) == 1, (
            f"GET /api/sessions phải đánh dấu đúng 1 phiên có is_current=True: {tp_sessions!r}"
        )
        tp_sid = current_sessions[0]["id"]
        STATE["truongphong_sid"] = tp_sid

        # Kiểm tra ABAC của truongphong (MANAGER / SALES) với doc_4 (CONFIDENTIAL / IT_SEC) -> 403 FORBIDDEN
        tp_doc4 = client.get(
            "/api/documents/4",
            headers=_bearer(tp_at, TRUONGPHONG_INIT_IP, TRUONGPHONG_INIT_UA),
        )
        _assert_error(tp_doc4, 403, "FORBIDDEN")

        # 2. Đăng nhập nhanvien (STAFF / SALES)
        nv_login = client.post(
            "/api/auth/login",
            json={"username": "nhanvien", "password": DEMO_PASSWORD},
            headers=_context_headers(NHANVIEN_IP, "MiniIAM-Staff-Browser/1.0"),
        )
        assert nv_login.status_code == 200, (
            f"Đăng nhập nhanvien thất bại: {nv_login.status_code} {nv_login.text}"
        )
        nv_at = nv_login.json()["access_token"]
        nv_rt, _ = _extract_refresh_cookie(nv_login)
        STATE["nhanvien_at"] = nv_at
        STATE["nhanvien_rt"] = nv_rt

        nv_headers = _bearer(nv_at, NHANVIEN_IP, "MiniIAM-Staff-Browser/1.0")

        # Happy path: nhanvien đọc được doc_1 (PUBLIC) và doc_2 (INTERNAL / SALES)
        assert client.get("/api/documents/1", headers=nv_headers).status_code == 200
        assert client.get("/api/documents/2", headers=nv_headers).status_code == 200

        # 3. [IDOR] nhanvien đọc doc_3 (CONFIDENTIAL / SALES) -> 403 FORBIDDEN
        _assert_error(client.get("/api/documents/3", headers=nv_headers), 403, "FORBIDDEN")

        # 4. [IDOR] nhanvien đọc doc_4 (CONFIDENTIAL / IT_SEC) -> 403 FORBIDDEN
        _assert_error(client.get("/api/documents/4", headers=nv_headers), 403, "FORBIDDEN")

        # 5. [Leo thang đặc quyền] nhanvien gọi GET /api/audit-logs -> 403 FORBIDDEN
        _assert_error(client.get("/api/audit-logs", headers=nv_headers), 403, "FORBIDDEN")

        # 6. [IDOR] nhanvien gọi DELETE /api/sessions/{sid_cua_truongphong} -> 403 FORBIDDEN
        _assert_error(
            client.delete(f"/api/sessions/{tp_sid}", headers=nv_headers),
            403,
            "FORBIDDEN",
        )

        # 7. nhanvien truyền ?all=true không được phép xem phiên của truongphong
        nv_all_sessions = client.get("/api/sessions?all=true", headers=nv_headers)
        if nv_all_sessions.status_code == 200:
            returned_ids = {s["id"] for s in _extract_items(nv_all_sessions.json())}
            assert tp_sid not in returned_ids, (
                "nhanvien không được thấy phiên của truongphong khi truyền ?all=true"
            )
        else:
            _assert_error(nv_all_sessions, 403, "FORBIDDEN")

        # 8. [Leo thang đặc quyền] nhanvien (STAFF) gọi POST /api/auth/register -> 403 FORBIDDEN + log CRITICAL
        nv_register = client.post(
            "/api/auth/register",
            json={
                "username": f"qa_privesc_nv_{uuid.uuid4().hex[:6]}",
                "password": DEMO_PASSWORD,
                "role": "ADMIN",
                "department": "IT_SEC",
            },
            headers=nv_headers,
        )
        _assert_error(nv_register, 403, "FORBIDDEN")

        # 9. [Leo thang đặc quyền] truongphong (MANAGER) gọi POST /api/auth/register -> 403 FORBIDDEN
        tp_register = client.post(
            "/api/auth/register",
            json={
                "username": f"qa_privesc_tp_{uuid.uuid4().hex[:6]}",
                "password": DEMO_PASSWORD,
                "role": "STAFF",
                "department": "SALES",
            },
            headers=_bearer(tp_at, TRUONGPHONG_INIT_IP, TRUONGPHONG_INIT_UA),
        )
        _assert_error(tp_register, 403, "FORBIDDEN")


# ---------------------------------------------------------------------------
# Nhóm 6: Đối soát Audit Log, Thu hồi Phiên từ xa & Đăng xuất
# ---------------------------------------------------------------------------


def test_06_audit_log_verification_and_admin_revoke() -> None:
    """admin đối soát đầy đủ Audit Log (không rò secret), thu hồi phiên truongphong và xác nhận logout."""
    tp_sid = STATE["truongphong_sid"]
    tp_at = STATE["truongphong_fresh_at"]
    tp_secret = STATE["truongphong_secret"]
    nv_at = STATE["nhanvien_at"]
    nv_rt = STATE["nhanvien_rt"]

    with _new_client() as client:
        # 1. Đăng nhập admin (ADMIN / IT_SEC)
        admin_headers = _login_admin_headers(client)

        # 2. Admin xem toàn bộ phiên hệ thống (?all=true) và thu hồi phiên của truongphong
        all_sessions_resp = client.get("/api/sessions?all=true", headers=admin_headers)
        assert all_sessions_resp.status_code == 200, (
            f"Admin GET /api/sessions?all=true thất bại: "
            f"{all_sessions_resp.status_code} {all_sessions_resp.text}"
        )
        all_sessions = _extract_items(all_sessions_resp.json())
        all_session_ids = {s["id"] for s in all_sessions}
        assert tp_sid in all_session_ids, "Admin phải thấy phiên hoạt động của truongphong"
        tp_session_entry = next(s for s in all_sessions if s["id"] == tp_sid)
        assert tp_session_entry.get("username") == "truongphong", (
            f"GET /api/sessions?all=true (Admin) phải điền trường username cho TV5: {tp_session_entry!r}"
        )

        revoke_resp = client.delete(f"/api/sessions/{tp_sid}", headers=admin_headers)
        assert revoke_resp.status_code in (200, 204), (
            f"Admin thu hồi phiên truongphong thất bại: "
            f"{revoke_resp.status_code} {revoke_resp.text}"
        )

        # Kiểm tra Access Token của truongphong lập tức vô hiệu hóa với 401 SESSION_REVOKED
        tp_after_revoke = client.get(
            "/api/documents/1",
            headers=_bearer(tp_at, TRUONGPHONG_INIT_IP, TRUONGPHONG_INIT_UA),
        )
        _assert_error(tp_after_revoke, 401, "SESSION_REVOKED")

        # 3. Kiểm tra POST /api/auth/logout của nhanvien -> vô hiệu hóa phiên ngay lập tức
        logout_resp = client.post(
            "/api/auth/logout",
            headers={
                **_bearer(nv_at, NHANVIEN_IP, "MiniIAM-Staff-Browser/1.0"),
                "Cookie": f"refresh_token={nv_rt}",
            },
        )
        assert logout_resp.status_code in (200, 204), (
            f"POST /api/auth/logout thất bại: {logout_resp.status_code} {logout_resp.text}"
        )
        _assert_refresh_cookie_cleared(logout_resp)

        nv_after_logout = client.get(
            "/api/documents/1",
            headers=_bearer(nv_at, NHANVIEN_IP, "MiniIAM-Staff-Browser/1.0"),
        )
        _assert_error(nv_after_logout, 401, "SESSION_REVOKED")

        # 4. Đối soát toàn bộ bảng Audit Log
        logs_resp = client.get("/api/audit-logs?limit=200", headers=admin_headers)
        assert logs_resp.status_code == 200, (
            f"Admin GET /api/audit-logs thất bại: {logs_resp.status_code} {logs_resp.text}"
        )
        logs = _extract_items(logs_resp.json())
        assert len(logs) >= 10, f"Số lượng bản ghi audit_logs quá ít ({len(logs)})"

        # Kiểm tra metadata, thứ tự mới nhất lên đầu (created_at DESC) và KHÔNG rò dữ liệu nhạy cảm
        timestamps: list[datetime] = []
        for entry in logs:
            for field in ("action", "status", "severity", "ip_address", "user_agent", "created_at"):
                assert field in entry and entry[field] is not None, (
                    f"Bản ghi audit_logs thiếu trường '{field}': {entry!r}"
                )
            timestamps.append(_parse_iso_datetime(entry["created_at"]))
            detail_str = str(entry.get("detail") or "")
            assert tp_secret not in detail_str, "LỖI BẢO MẬT: totp_secret bị ghi vào audit_logs.detail!"
            assert DEMO_PASSWORD not in detail_str, "LỖI BẢO MẬT: mật khẩu gốc bị ghi vào audit_logs.detail!"

        assert timestamps == sorted(timestamps, reverse=True), (
            "GET /api/audit-logs phải sắp xếp mới nhất lên đầu (created_at DESC)"
        )

        # Xác minh tồn tại đủ 14 sự kiện khóa cứng kèm đúng (status, severity) theo PROJECT_SPEC.md v3
        observed = {(e["action"], e["status"], e["severity"]) for e in logs}
        required_events = [
            ("USER_REGISTER", "SUCCESS", "INFO"),
            ("LOGIN_SUCCESS", "SUCCESS", "INFO"),
            ("LOGIN_FAILED", "DENIED", "WARN"),
            ("INVALID_TOTP", "DENIED", "WARN"),
            ("ACCOUNT_LOCKED", "DENIED", "WARN"),
            ("2FA_ENABLED", "SUCCESS", "INFO"),
            ("STEP_UP_SUCCESS", "SUCCESS", "INFO"),
            ("LOGOUT", "SUCCESS", "INFO"),
            ("SESSION_REVOKED", "SUCCESS", "WARN"),
            ("TOKEN_REUSE_DETECTED", "ALERT", "CRITICAL"),
            ("DOC_ACCESS", "SUCCESS", "INFO"),
            ("STEP_UP_CHALLENGE", "DENIED", "WARN"),
            ("IDOR_OR_FORBIDDEN", "DENIED", "CRITICAL"),
            ("UNAUTHORIZED_AUDIT_ACCESS", "DENIED", "CRITICAL"),
        ]
        missing = [evt for evt in required_events if evt not in observed]
        assert not missing, (
            f"Thiếu bản ghi Audit Log bắt buộc (action, status, severity): {missing}\n"
            f"Hiện có trong DB: {sorted(observed)}"
        )

        # 5. Kiểm tra bộ lọc ?severity=CRITICAL cho giao diện cảnh báo đỏ
        crit_resp = client.get("/api/audit-logs?severity=CRITICAL&limit=100", headers=admin_headers)
        assert crit_resp.status_code == 200
        crit_logs = _extract_items(crit_resp.json())
        assert crit_logs, "Bộ lọc ?severity=CRITICAL không trả về bản ghi nào"
        assert all(e["severity"] == "CRITICAL" for e in crit_logs), (
            "Bộ lọc ?severity=CRITICAL vẫn trả về bản ghi khác mức CRITICAL"
        )
        crit_actions = {e["action"] for e in crit_logs}
        assert {"TOKEN_REUSE_DETECTED", "IDOR_OR_FORBIDDEN", "UNAUTHORIZED_AUDIT_ACCESS"}.issubset(
            crit_actions
        ), f"Thiếu cảnh báo CRITICAL bắt buộc, hiện có: {crit_actions}"
        assert any(
            e["action"] == "IDOR_OR_FORBIDDEN" and e.get("target") == "auth:register"
            for e in crit_logs
        ), "Thiếu bản ghi CRITICAL IDOR_OR_FORBIDDEN cho target='auth:register'"


# ---------------------------------------------------------------------------
# Nhóm 7: Chống Brute-force OTP trên /api/auth/2fa/verify & /api/auth/step-up
# ---------------------------------------------------------------------------


def test_07_otp_bruteforce_lockout() -> None:
    """Nhập sai OTP 5 lần ở /2fa/verify và /step-up -> lần 1..5 trả 401 INVALID_TOTP, lần 6+ trả 429 ACCOUNT_LOCKED."""
    suffix = uuid.uuid4().hex[:8]
    a = int(suffix[:2], 16) % 250 + 1
    b = int(suffix[2:4], 16) % 250 + 1
    c = int(suffix[4:6], 16) % 250 + 1
    d = int(suffix[6:8], 16) % 250 + 1

    verify_user = f"qa_otp_verify_{suffix}"
    verify_ip_1 = f"10.97.{a}.{b}"
    verify_ip_2 = f"10.96.{c}.{d}"

    stepup_user = f"qa_otp_stepup_{suffix}"
    stepup_ip_1 = f"10.95.{a}.{b}"
    stepup_ip_2 = f"10.94.{c}.{d}"

    otp_ua = "MiniIAM-OTP-Lockout-Test/1.0"

    with _new_client() as client:
        admin_headers = _login_admin_headers(client)

        # --- Nhánh 1: Brute-force OTP trên POST /api/auth/2fa/verify ---
        reg_verify = client.post(
            "/api/auth/register",
            json={
                "username": verify_user,
                "password": DEMO_PASSWORD,
                "role": "STAFF",
                "department": "SALES",
            },
            headers=admin_headers,
        )
        assert reg_verify.status_code == 201, f"Tạo {verify_user} thất bại: {reg_verify.text}"

        login_verify = client.post(
            "/api/auth/login",
            json={"username": verify_user, "password": DEMO_PASSWORD},
            headers=_context_headers(verify_ip_1, otp_ua),
        )
        assert login_verify.status_code == 200, f"Login {verify_user} thất bại: {login_verify.text}"
        verify_at = login_verify.json()["access_token"]

        setup_verify = client.post(
            "/api/auth/2fa/setup",
            headers=_bearer(verify_at, verify_ip_1, otp_ua),
        )
        assert setup_verify.status_code == 200, f"2fa/setup {verify_user} thất bại: {setup_verify.text}"
        verify_secret = setup_verify.json()["secret"]

        # Lần sai 1..5 -> đều trả 401 INVALID_TOTP (lần 5 kích hoạt khóa 5 phút cho cả user & IP)
        for _ in range(5):
            bad_resp = client.post(
                "/api/auth/2fa/verify",
                json={"otp_code": _wrong_totp(verify_secret)},
                headers=_bearer(verify_at, verify_ip_1, otp_ua),
            )
            _assert_error(bad_resp, 401, "INVALID_TOTP")

        # Lần 6 gửi ĐÚNG OTP vẫn phải bị chặn 429 ACCOUNT_LOCKED
        locked_verify = client.post(
            "/api/auth/2fa/verify",
            json={"otp_code": _totp_now(verify_secret)},
            headers=_bearer(verify_at, verify_ip_1, otp_ua),
        )
        _assert_error(locked_verify, 429, "ACCOUNT_LOCKED")

        # Điều kiện OR (user bị khóa): đổi sang IP khác vẫn bị 429 ACCOUNT_LOCKED
        locked_verify_other_ip = client.post(
            "/api/auth/2fa/verify",
            json={"otp_code": _totp_now(verify_secret)},
            headers=_bearer(verify_at, verify_ip_2, otp_ua),
        )
        _assert_error(locked_verify_other_ip, 429, "ACCOUNT_LOCKED")

        # Điều kiện OR (IP bị khóa): thử login tài khoản khác từ verify_ip_1 bị chặn ngay 429 ACCOUNT_LOCKED
        locked_verify_ip = client.post(
            "/api/auth/login",
            json={"username": f"ghost_{suffix}", "password": DEMO_PASSWORD},
            headers=_context_headers(verify_ip_1, otp_ua),
        )
        _assert_error(locked_verify_ip, 429, "ACCOUNT_LOCKED")

        # --- Nhánh 2: Brute-force OTP trên POST /api/auth/step-up ---
        reg_stepup = client.post(
            "/api/auth/register",
            json={
                "username": stepup_user,
                "password": DEMO_PASSWORD,
                "role": "MANAGER",
                "department": "SALES",
            },
            headers=admin_headers,
        )
        assert reg_stepup.status_code == 201, f"Tạo {stepup_user} thất bại: {reg_stepup.text}"

        login_stepup = client.post(
            "/api/auth/login",
            json={"username": stepup_user, "password": DEMO_PASSWORD},
            headers=_context_headers(stepup_ip_1, otp_ua),
        )
        assert login_stepup.status_code == 200, f"Login {stepup_user} thất bại: {login_stepup.text}"
        stepup_at = login_stepup.json()["access_token"]

        setup_stepup = client.post(
            "/api/auth/2fa/setup",
            headers=_bearer(stepup_at, stepup_ip_1, otp_ua),
        )
        assert setup_stepup.status_code == 200, f"2fa/setup {stepup_user} thất bại: {setup_stepup.text}"
        stepup_secret = setup_stepup.json()["secret"]

        enable_stepup_2fa = client.post(
            "/api/auth/2fa/verify",
            json={"otp_code": _totp_now(stepup_secret)},
            headers=_bearer(stepup_at, stepup_ip_1, otp_ua),
        )
        assert enable_stepup_2fa.status_code == 200, (
            f"Bật 2FA cho {stepup_user} thất bại: {enable_stepup_2fa.text}"
        )

        # Lần sai 1..5 trên /api/auth/step-up -> đều trả 401 INVALID_TOTP (lần 5 kích hoạt khóa 5 phút)
        for _ in range(5):
            bad_stepup = client.post(
                "/api/auth/step-up",
                json={"otp_code": _wrong_totp(stepup_secret)},
                headers=_bearer(stepup_at, stepup_ip_1, otp_ua),
            )
            _assert_error(bad_stepup, 401, "INVALID_TOTP")

        # Lần 6 gửi ĐÚNG OTP tới /api/auth/step-up vẫn phải bị chặn 429 ACCOUNT_LOCKED
        locked_stepup = client.post(
            "/api/auth/step-up",
            json={"otp_code": _totp_now(stepup_secret)},
            headers=_bearer(stepup_at, stepup_ip_1, otp_ua),
        )
        _assert_error(locked_stepup, 429, "ACCOUNT_LOCKED")

        # Điều kiện OR (user bị khóa dùng chung với /login và /step-up từ IP khác)
        locked_stepup_other_ip = client.post(
            "/api/auth/step-up",
            json={"otp_code": _totp_now(stepup_secret)},
            headers=_bearer(stepup_at, stepup_ip_2, otp_ua),
        )
        _assert_error(locked_stepup_other_ip, 429, "ACCOUNT_LOCKED")

        locked_stepup_login = client.post(
            "/api/auth/login",
            json={
                "username": stepup_user,
                "password": DEMO_PASSWORD,
                "otp_code": _totp_now(stepup_secret),
            },
            headers=_context_headers(stepup_ip_2, otp_ua),
        )
        _assert_error(locked_stepup_login, 429, "ACCOUNT_LOCKED")

        # Đối soát Audit Log: cả 2 tài khoản đều có bản ghi ACCOUNT_LOCKED (DENIED, WARN)
        locked_logs_resp = client.get(
            "/api/audit-logs?action=ACCOUNT_LOCKED&limit=50",
            headers=admin_headers,
        )
        assert locked_logs_resp.status_code == 200
        locked_logs = _extract_items(locked_logs_resp.json())
        locked_usernames = {
            e.get("username")
            for e in locked_logs
            if e.get("status") == "DENIED" and e.get("severity") == "WARN"
        }
        assert {verify_user, stepup_user}.issubset(locked_usernames), (
            f"Thiếu audit log ACCOUNT_LOCKED cho brute-force OTP: "
            f"cần {{{verify_user!r}, {stepup_user!r}}}, nhận {locked_usernames!r}"
        )

