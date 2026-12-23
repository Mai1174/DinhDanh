# AGENTS.md — Quy tắc & Bảng Đính Chính Bắt Buộc cho AI / Thành viên

> **Tệp nguồn chuẩn duy nhất (Single Source of Truth):** `PROJECT_SPEC.md` (Bản chốt cuối v3).
> Mọi tài liệu PDF hoặc ghi chú cũ (`TieuChi.pdf`, `vai tro.pdf`, prompt cũ) **ĐÃ CŨ Ở MỘT SỐ ĐIỂM**. Khi có khác biệt, **bắt buộc dùng cái mới trong bảng dưới đây và trong `PROJECT_SPEC.md`**.

---

## 1. Trình tự bắt buộc TRƯỚC KHI viết/sửa bất kỳ dòng code nào

```bash
git fetch origin --prune
git checkout feat/tvX-...        # đúng nhánh cá nhân của bạn
git merge origin/dev             # đồng bộ với dev trước khi sửa code
```

- **Luật PR:** Mọi PR hằng ngày CHỈ nhắm vào `dev` (`feat/tvX-... -> dev`). CẤM mở PR thẳng vào `main` (`main` chỉ nhận PR từ `dev` khi toàn bộ `pytest` xanh).
- **Quyền sở hữu file:** Chỉ sửa file thuộc quyền mình ở `PROJECT_SPEC.md` Mục 3. **Cấm sửa** `models.py`, `schemas.py`, `main.py`, `config.py`, `database.py`, `utils/request.py`, `utils/time.py`, `.env.example`, `backend/requirements.txt` hoặc file của thành viên khác.

---

## 2. Bảng Đính Chính: Cái Cũ (KHÔNG DÙNG) → Cái Mới (BẮT BUỘC DÙNG)

| Chủ đề | Vai trò | Cái cũ (trong PDF / code cũ — KHÔNG dùng) | Cái mới (BẮT BUỘC dùng theo `dev` & Spec v3) |
| :--- | :--- | :--- | :--- |
| **Thứ tự `POST /api/auth/refresh`** | **TV2** | Kiểm tra `token.is_revoked == True` trước `session.is_active == False` | Kiểm tra **`session.is_active == False` (`401 SESSION_REVOKED`) TRƯỚC** `token.is_revoked == True` (`401 TOKEN_REUSE_DETECTED`). Dùng `JSONResponse` + `resp.delete_cookie("refresh_token", path="/api/auth")` khi trả `401`. |
| **Logic `require_step_up`** | **TV2** | Gộp đổi IP/UA với cửa sổ 180s (`step_up_verified_at`) | **Cách A:** Đổi IP (`get_client_ip(request)`) hoặc User-Agent (`get_user_agent(request)`) → **LUÔN ném `403 STEP_UP_REQUIRED` ngay**, không tái sử dụng `step_up_verified_at` cũ. Chỉ kiểm tra 180s cho tài liệu `CONFIDENTIAL` trên đúng IP/UA gốc. |
| **Nguồn phát Session & Token** | **TV2** | Tự tạo thêm hàm phát token riêng song song với `auth_service` | Dùng duy nhất `app/services/token_service.py`: giữ nguyên chữ ký `create_session_and_tokens(db, user, ip_address, user_agent) -> (session, access_token, raw_refresh_token)` và dùng chung `issue_refresh_token(...)` (không `db.commit()` bên trong). |
| **So sánh `datetime` SQLite** | **TV2, TV3** | Trừ/so sánh trực tiếp `token.expires_at < utcnow()` hoặc `utcnow() - session.step_up_verified_at` | Import **`utcnow, ensure_utc` từ `app.utils.time`** và **luôn bọc `ensure_utc(dt)`** trước khi trừ/so sánh vì SQLite trả `datetime` naive. |
| **Response `GET /api/sessions`** | **TV2** | Chỉ trả các cột ORM thô của `UserSession` | `SessionOut` đã có sẵn `is_current` và `username`: TV2 nhớ điền **`is_current = (s.id == current_session.id)`** và **`username`** (khi `ADMIN` gọi `?all=true`) để khớp `SessionsPage.jsx` của TV5. |
| **Endpoint `GET /api/audit-logs`** | **TV3** | Chỉ lọc `severity`, `action`, `username` | Hỗ trợ đủ `?severity=`, `?action=`, `?username=`, **`?limit=` (mặc định 200)** và **`?offset=` (mặc định 0)**, sắp xếp `created_at DESC` để khớp `AuditLogsPage.jsx` của TV5. |
| **Reset DB mẫu** | **TV3** | `seed.py --reset` chỉ xóa 5 bảng cũ | Bắt buộc xóa sạch **cả 6 bảng** (bao gồm **`ip_login_attempts`**) trước khi seed lại 3 user + 4 tài liệu. |
| **Contract FE giữa TV4 ↔ TV5** | **TV4, TV5** | Tự đặt tên export / hook khác nhau | `frontend/src/api/client.js` dùng **`export default api`** (`baseURL: "/api"`, `withCredentials: true`, có `isRefreshing` + hàng đợi request). `AuthContext.jsx` expose **`useAuth()`** trả về tối thiểu **`{ user, accessToken, logout }`** (lưu trong RAM, cấm `localStorage`/`sessionStorage`). |
| **Danh sách Audit Action ở UI** | **TV5** | 12 action (thiếu 2 action đăng nhập sai) | Đủ **14 action** Mục 5.7 (bổ sung **`LOGIN_FAILED`** và **`INVALID_TOTP`** vào `KNOWN_ACTIONS` của `AuditLogsPage.jsx`). |
| **HTTP 422, `2fa/setup`, `/register` & OTP Lockout** | **TV1, TV6** | `status.HTTP_422_UNPROCESSABLE_ENTITY`; cho gọi lại `/2fa/setup` khi đã bật 2FA; `/api/auth/register` mở công khai; `/2fa/verify` & `/step-up` chưa giới hạn thử sai OTP | Dùng số nguyên **`422`**; `/2fa/setup` chặn **`403 FORBIDDEN`** nếu `user.is_2fa_enabled == True`; **`POST /api/auth/register` chỉ cho `ADMIN` gọi** (không token → `401`; khác `ADMIN` → `403 FORBIDDEN` + log `IDOR_OR_FORBIDDEN` `CRITICAL`; TV6 cần đính kèm Bearer token của `admin` trong `test_01` và test `422` trên `/api/auth/login` ở `test_00`); áp dụng khóa kép 5 lần sai (`429 ACCOUNT_LOCKED`) cho cả OTP ở **`/2fa/verify`** và **`/step-up`**. |
| **Thư viện kiểm thử QA** | **TV6** | Thêm `pytest`/`httpx` vào `backend/requirements.txt` | Quản lý riêng tại **`tests/requirements-test.txt`** (`pytest`, `httpx`, `pyotp`). Không sửa `backend/requirements.txt`. |

---

## 3. Lưu ý tích hợp không xung đột (nếu bạn đã code dở ở máy local)

1. Nếu bạn đã viết code trong các file mình sở hữu nhưng chưa commit, hãy giữ an toàn code local trước khi kéo `dev`:
   ```bash
   git add <các-file-của-bạn>
   git commit -m "wip: save local progress"
   git fetch origin --prune
   git merge origin/dev
   ```
2. TV1 giữ nguyên các file thuộc quyền sở hữu TV2–TV6 (`dependencies.py`, `routers/sessions.py`, `routers/documents.py`, `routers/audit.py`, `services/audit.py`, `frontend/`, `tests/`) nên `git merge origin/dev` sẽ **không tạo conflict** ở các file bạn đang code (trừ trường hợp TV2 đã sửa `services/token_service.py` từ bản trước commit `1b69555` — khi đó giữ code rotate của TV2 nhưng giữ đúng chữ ký `create_session_and_tokens` & `issue_refresh_token`).
3. Đối chiếu lại code local của bạn với **Bảng Đính Chính ở Mục 2** ở trên trước khi mở PR vào `dev`.
