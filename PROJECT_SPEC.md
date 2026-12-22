# PROJECT_SPEC.md — Mini-IAM & Secure Document Portal (Bản chốt cuối v3)

> **Quy tắc bất biến:** Đây là tệp nguồn chuẩn duy nhất (Single Source of Truth) của dự án. Toàn bộ 6 thành viên và các phiên AI hỗ trợ bắt buộc tuân thủ tuyệt đối tên bảng, tên cột, chữ ký hàm, mã lỗi và bảng `action` nhật ký kiểm toán trong tài liệu này.
>
> **⚠️ Ghi đè tài liệu cũ:** Mọi tệp PDF/ghi chú chia việc ban đầu (`TieuChi.pdf`, `vai tro.pdf`, tin nhắn cũ) chỉ mang tính tham khảo lịch sử. **Khi có bất kỳ khác biệt nào (đặc biệt là thứ tự kiểm tra `/auth/refresh` của TV2 và `require_step_up` Cách A), bắt buộc tuân theo `PROJECT_SPEC.md` này.**

---

## 0. ⚠️ BẮT BUỘC TRƯỚC KHI VIẾT BẤT KỲ DÒNG CODE NÀO

> **Dành cho mọi AI/agent và mọi thành viên. Không có ngoại lệ.**

**Code trên máy bạn gần như chắc chắn đã cũ.** Nhánh `dev` là nguồn tích hợp duy nhất và thay đổi liên tục. Nếu bạn bắt đầu sửa logic trên một bản sao lỗi thời, bạn sẽ:

- Ghi đè hoặc làm mất công việc của thành viên khác (silent revert).
- Viết code dựa trên chữ ký hàm / schema / error_code đã bị sửa, sinh lỗi tích hợp khó truy (integration drift).
- Tạo merge conflict trên hàng trăm dòng không liên quan.

**Trình tự bắt buộc, chạy trước mọi việc khác:**

```bash
git fetch origin --prune          # 1. Lấy về mọi thay đổi mới nhất từ remote
git checkout feat/tvX-...         # 2. Về đúng nhánh cá nhân của mình
git merge origin/dev              # 3. Đồng bộ với dev TRƯỚC khi sửa code
```

Sau đó mới đọc `PROJECT_SPEC.md`, đọc các file khung liên quan, rồi mới code.

**Ba điều cấm:**

1. **Cấm** bắt đầu sửa code khi chưa chạy `git merge origin/dev` ở bước trên. Nếu bạn là AI đang được giao việc mà chưa thấy lệnh này trong ngữ cảnh, **hãy chạy nó trước và báo lại người dùng**.
2. **Cấm** sửa file ngoài danh sách sở hữu ở Mục 3. Seam giữa các tầng (schemas, models, chữ ký service, error_code, cookie, JWT claims) do TV1 giữ; cần thay đổi thì mở issue/PR cho TV1, không tự sửa.
3. **Cấm** merge thẳng vào `main`. `main` chỉ nhận bản hoàn thiện cuối đã xanh toàn bộ `pytest` (Mục 6). **Mọi PR đều phải nhắm vào `dev`; `main` chỉ nhận PR đi ra từ `dev`** — xem bảng luật PR ở Mục 6.

**Kiểm tra nhanh trước khi commit:** `git log --oneline origin/dev..HEAD` phải rỗng hoặc chỉ chứa commit của chính bạn; `git log --oneline HEAD..origin/dev` phải rỗng (không còn commit dev nào bạn chưa có).

---

## 1. Bối cảnh, Mục tiêu & Phạm vi hệ thống

- **Tên đề tài:** Mini-IAM & Secure Document Portal — Hệ thống xác thực danh tính đa nhân tố và kiểm soát truy cập theo ngữ cảnh cho cổng quản lý tài liệu nội bộ.
- **Quy mô & Thời hạn:** Nhóm 6 sinh viên, hoàn thiện trong 7 ngày; giữ nghiệp vụ tối giản (3–4 màn hình chính, 1 dịch vụ API) để dồn toàn bộ chiều sâu vào vòng đời bảo mật định danh: *Định danh → Xác thực đa lớp → Quản lý phiên chống đánh cắp → Xác thực nâng cao theo ngữ cảnh (Step-up) → Giám sát & Truy vết*.
- **Bài toán nghiệp vụ:** Quản lý và tra cứu tài liệu nội bộ chia theo 3 mức độ bảo mật (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`) và theo đơn vị sở hữu (`department`). Người dùng chỉ xem được tài liệu khi thỏa đồng thời vai trò (RBAC), thuộc tính tài nguyên (ABAC) và ngữ cảnh xác thực tại thời điểm truy cập.

## 2. Công nghệ bắt buộc (Locked Tech Stack)

Không thành viên hoặc AI nào được tự ý đổi công nghệ hay thêm thư viện ngoài danh sách sau:

- **Backend:** Python 3.11+, `FastAPI`, `Uvicorn`, `SQLAlchemy 2.0`, `Pydantic v2`, cơ sở dữ liệu `SQLite` (đường dẫn cố định tại `backend/data/app.db`, không dùng Redis).
- **Thư viện bảo mật Backend (`backend/requirements.txt`):** `argon2-cffi` (băm mật khẩu), `pyotp` (TOTP 6 số), `qrcode[pil]` (sinh QR Base64), `PyJWT` (ký/xác minh JWT HS256), `python-dotenv`.
- **Thư viện Kiểm thử QA (`tests/requirements-test.txt` — TV6 tự quản lý):** `pytest`, `httpx`, `pyotp`.
- **Frontend:** `React 18` + `Vite`, `axios`, `react-router-dom`.
- **Khắc phục lỗi Cookie/CORS:** Cấu hình `frontend/vite.config.js` proxy toàn bộ `/api` sang `http://localhost:8000` để Frontend và Backend chạy cùng nguồn (*same-origin*), đảm bảo trình duyệt gửi cookie `HttpOnly; SameSite=Strict` ổn định.

## 3. Cấu trúc thư mục & Quyền sở hữu file theo 6 nhánh GitHub

Mỗi thành viên chỉ được phép chỉnh sửa các tệp thuộc quyền sở hữu của mình trên nhánh riêng:

```text
mini-iam-portal/
├── PROJECT_SPEC.md               # TV1 sở hữu (Bản chuẩn v3 — Single Source of Truth)
├── AGENTS.md                     # TV1 sở hữu (Lưu ý & bảng đính chính tự động cho AI)
├── .env.example                  # TV1 sở hữu (Khóa tên biến môi trường chung)
├── .github/
│   ├── CODEOWNERS                # TV1 sở hữu (Khóa người duyệt PR)
│   └── workflows/
│       └── pr-source-guard.yml   # TV1 sở hữu (CI chặn PR vào main nếu nguồn != dev)
├── scripts/
│   └── setup_branch_protection.py # TV1 sở hữu (Script quản trị branch protection GitHub)
├── docker-compose.yml            # TV3 sở hữu
├── backend/
│   ├── requirements.txt          # TV1 sở hữu (Không thêm gói test của TV6 vào đây)
│   ├── seed.py                   # TV3 sở hữu (Tạo 3 user + 4 tài liệu mẫu, hỗ trợ --reset)
│   └── app/
│       ├── main.py               # TV1 sở hữu (Gắn routers + 3 exception handler top-level)
│       ├── config.py             # TV1 sở hữu (Đọc .env từ thư mục gốc bằng Path.resolve())
│       ├── database.py           # TV1 sở hữu (Resolve cố định backend/data/app.db + tự tạo thư mục)
│       ├── models.py             # TV1 sở hữu (KHÓA CỨNG — 6 bảng)
│       ├── schemas.py            # TV1 sở hữu (KHÓA CỨNG — gồm Union LoginResponse & SessionOut)
│       ├── dependencies.py       # TV1 tạo stub, TV2 viết ruột logic
│       ├── utils/
│       │   ├── __init__.py       # TV1 sở hữu
│       │   ├── request.py        # TV1 sở hữu (get_client_ip, get_user_agent dùng chung)
│       │   └── time.py           # TV1 sở hữu (utcnow, ensure_utc xử lý datetime naive SQLite)
│       ├── routers/
│       │   ├── auth.py           # TV1 sở hữu
│       │   ├── sessions.py       # TV2 sở hữu (prefix="/api": /auth/refresh, /auth/logout, /sessions, /sessions/{sid})
│       │   ├── documents.py      # TV3 sở hữu
│       │   └── audit.py          # TV3 sở hữu
│       └── services/
│           ├── auth_service.py   # TV1 sở hữu (Argon2id, TOTP, Rate Limit user + IP)
│           ├── token_service.py  # TV1 dựng sẵn seam create_session_and_tokens/issue_refresh_token, TV2 giữ chữ ký & hoàn thiện rotate/reuse
│           └── audit.py          # TV1 tạo stub write_audit_log(), TV3 viết ruột logic
├── frontend/
│   ├── package.json              # TV4 sở hữu
│   ├── index.html                # TV4 sở hữu
│   ├── vite.config.js            # TV4 sở hữu (phối hợp TV3 cấu hình proxy /api -> localhost:8000)
│   └── src/
│       ├── App.jsx               # TV4 sở hữu
│       ├── api/client.js         # TV4 sở hữu (Axios withCredentials + hàng đợi auto-refresh)
│       ├── context/AuthContext.jsx # TV4 sở hữu (lưu Access Token trong RAM, cấm localStorage)
│       ├── components/StepUpModal.jsx # TV4 sở hữu
│       └── pages/
│           ├── LoginPage.jsx     # TV4 sở hữu
│           ├── Setup2FAPage.jsx  # TV4 sở hữu
│           ├── DocumentsPage.jsx # TV4 sở hữu
│           ├── SessionsPage.jsx  # TV5 sở hữu (bắt buộc import api/client.js)
│           └── AuditLogsPage.jsx # TV5 sở hữu (bắt buộc import api/client.js)
├── tests/
│   ├── requirements-test.txt     # TV6 sở hữu (pytest, httpx, pyotp)
│   └── test_demo_5_steps.py      # TV6 sở hữu (Black-box HTTP E2E)
└── postman/mini_iam_demo.json    # TV6 sở hữu
```

### Quy ước biến môi trường (`.env.example`)

```env
DATABASE_URL=sqlite:///./data/app.db
JWT_SECRET=super-secret-change-in-demo-2026
JWT_ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=5
REFRESH_TOKEN_EXPIRE_DAYS=7
STEP_UP_TTL_SECONDS=180
COOKIE_SECURE=false
MAX_FAILED_LOGIN_ATTEMPTS=5
LOCKOUT_MINUTES=5
```

## 4. Lược đồ Cơ sở dữ liệu (`models.py` — Khóa cứng 6 bảng, `snake_case`)

1. **`users`**: `id` (PK), `username` (unique), `password_hash` (Argon2id), `role` (`STAFF` | `MANAGER` | `ADMIN`), `department` (`SALES` | `IT_SEC`), `totp_secret` (nullable), `is_2fa_enabled` (bool, default `False`), `failed_login_attempts` (int, default `0`), `locked_until` (DateTime, nullable), `created_at`.
2. **`sessions`**: `id` (UUID string PK), `user_id` (FK), `ip_address` (str), `user_agent` (str), `is_active` (bool, default `True`), `step_up_verified_at` (DateTime, nullable), `created_at`, `last_seen_at`.
3. **`refresh_tokens`**: `id` (UUID string PK), `user_id` (FK), `session_id` (FK), `token_family_id` (UUID string), `token_hash` (SHA-256 hex, unique), `is_revoked` (bool, default `False`), `replaced_by_id` (UUID string, nullable), `expires_at` (DateTime), `created_at`.
4. **`documents`**: `id` (PK), `title` (str), `content` (text), `classification` (`PUBLIC` | `INTERNAL` | `CONFIDENTIAL`), `department` (`ALL` | `SALES` | `IT_SEC`), `created_at`.
5. **`audit_logs`**: `id` (PK), `user_id` (FK, nullable), `username` (str, nullable), `action` (str), `target` (str, nullable), `status` (`SUCCESS` | `DENIED` | `ALERT`), `severity` (`INFO` | `WARN` | `CRITICAL`), `ip_address` (str), `user_agent` (str), `detail` (str, nullable), `created_at` (UTC).
6. **`ip_login_attempts`**: `ip_address` (str, PK), `failed_attempts` (int, default `0`), `locked_until` (DateTime, nullable), `updated_at` (DateTime).

### Dữ liệu mẫu cố định (`seed.py` — TV3)

- `python seed.py --reset` bắt buộc xóa sạch **cả 6 bảng** (bao gồm `ip_login_attempts`) trước khi tạo lại dữ liệu gốc.
- **3 Tài khoản** (mật khẩu chung `Pass@1234` băm Argon2id, `is_2fa_enabled=False` lúc khởi tạo):
  - `nhanvien` (`role=STAFF`, `department=SALES`)
  - `truongphong` (`role=MANAGER`, `department=SALES`)
  - `admin` (`role=ADMIN`, `department=IT_SEC`)
- **4 Tài liệu mẫu:**
  - `id=1`: `PUBLIC`, `department=ALL` — *"Nội quy an toàn thông tin chung"*
  - `id=2`: `INTERNAL`, `department=SALES` — *"Báo cáo kinh doanh Quý 4"*
  - `id=3`: `CONFIDENTIAL`, `department=SALES` — *"Hợp đồng đối tác chiến lược"* (chỉ `MANAGER` phòng `SALES` hoặc `ADMIN`, bắt buộc Step-up OTP)
  - `id=4`: `CONFIDENTIAL`, `department=IT_SEC` — *"Tài liệu cấu hình mật mã hệ thống"* (chỉ `ADMIN`, dùng cho TV6 demo tấn công IDOR từ `nhanvien`/`truongphong`).

## 5. Hợp đồng API & Quy tắc Bảo mật

### 5.1. Định dạng lỗi JSON thống nhất (Top-level)

Mọi phản hồi lỗi `4xx/5xx` trả trực tiếp ở top-level (không bị bọc thêm `"detail"`), được đảm bảo bởi 3 exception handler trong `backend/app/main.py` (`HTTPException`, `RequestValidationError` trả `status_code=422`, và `Exception` trả `500`):

```json
{ "error_code": "MÃ_LỖI_CỐ_ĐỊNH", "message": "Mô tả ngắn bằng tiếng Việt" }
```

**Danh sách `error_code` khóa cứng:**
`INVALID_CREDENTIALS` (`401`), `INVALID_TOTP` (`401`), `TOKEN_EXPIRED` (`401`), `SESSION_REVOKED` (`401`), `TOKEN_REUSE_DETECTED` (`401`), `STEP_UP_REQUIRED` (`403`), `FORBIDDEN` (`403`), `ACCOUNT_LOCKED` (`429`), `VALIDATION_ERROR` (`422`), `INTERNAL_SERVER_ERROR` (`500`).

### 5.2. Danh sách Endpoint & Chủ sở hữu

| Method & URL | Chủ sở hữu | Input / Cookie | Output & Logic bảo mật bắt buộc |
| --- | --- | --- | --- |
| `POST /api/auth/register` | TV1 | Bearer JWT (`ADMIN` only) + `{username, password, role, department}` | Chỉ `ADMIN` được tạo tài khoản mới (không có token → `401`; khác `ADMIN` → ghi log `IDOR_OR_FORBIDDEN` mức `CRITICAL` và trả `403 FORBIDDEN`). Hợp lệ → băm mật khẩu `Argon2id`, tạo user, ghi log `USER_REGISTER` (`INFO`). |
| `POST /api/auth/login` | TV1 | `{username, password, otp_code?}` | Áp dụng quy tắc Rate-Limit & Lockout ở Mục 5.3. Nếu bật 2FA mà thiếu `otp_code` → trả HTTP `200 {"requires_2fa": true}` (không cấp token, không tăng bộ đếm sai). Đúng hết → reset cả 2 bộ đếm sai, gọi `create_session_and_tokens(db, user, ip, ua)` của TV2 tạo Session + Access JWT + set cookie `refresh_token` (`HttpOnly`, `SameSite=Strict`, `path="/api/auth"`), ghi log `LOGIN_SUCCESS`. |
| `POST /api/auth/2fa/setup` | TV1 | Bearer JWT | Nếu tài khoản đã bật 2FA (`is_2fa_enabled = True`) → trả `403 FORBIDDEN` (chống hạ cấp tắt 2FA). Nếu chưa bật → sinh và lưu tạm `totp_secret` (**giữ nguyên `is_2fa_enabled = False`**), trả `{secret, qr_base64}`. |
| `POST /api/auth/2fa/verify` | TV1 | Bearer JWT + `{otp_code}` | Xác minh OTP (`valid_window=1`). Đúng → bật `is_2fa_enabled = True`, ghi log `2FA_ENABLED`. Sai → trả `401 INVALID_TOTP`, ghi log `INVALID_TOTP`, giữ `is_2fa_enabled = False`. |
| `POST /api/auth/step-up` | TV1 | Bearer JWT + `{otp_code}` | Nếu user chưa bật 2FA → trả `403 FORBIDDEN`. Nếu OTP sai → trả `401 INVALID_TOTP`, ghi log `INVALID_TOTP`. Nếu OTP đúng → cập nhật đồng thời `session.step_up_verified_at = utcnow()`, `session.ip_address = get_client_ip(request)`, `session.user_agent = get_user_agent(request)` và ghi log `STEP_UP_SUCCESS`. |
| `POST /api/auth/refresh` | TV2 | Cookie `refresh_token` | Tuân thủ chính xác thứ tự 6 bước ở Mục 5.4 (`SESSION_REVOKED` kiểm tra trước `TOKEN_REUSE_DETECTED`). Dùng `JSONResponse` + `resp.delete_cookie(...)` khi vừa xóa cookie vừa trả `401`. *(Khai báo trong `routers/sessions.py` với `prefix="/api"`.)* |
| `POST /api/auth/logout` | TV2 | Bearer JWT + Cookie | Thu hồi session hiện tại (`is_active=False`) + revoke refresh token tương ứng, xóa cookie, ghi log `LOGOUT`. *(Khai báo trong `routers/sessions.py` với `prefix="/api"`.)* |
| `GET /api/sessions` | TV2 | Bearer JWT | Trả danh sách `SessionOut` các phiên đang hoạt động của chính user (nếu `ADMIN` có thể truyền `?all=true`). **Bắt buộc điền `is_current`** (`s.id == current_session.id`) và **`username`** (khi `?all=true`) để khớp `SessionsPage.jsx` của TV5. |
| `DELETE /api/sessions/{sid}` | TV2 | Bearer JWT | Chỉ chính chủ hoặc `ADMIN` mới được xóa (sai quyền → ghi log `IDOR_OR_FORBIDDEN` mức `CRITICAL` và trả `403 FORBIDDEN`). Xóa xong đặt `is_active=False`, vô hiệu hóa mọi refresh token của phiên đó, ghi log `SESSION_REVOKED` (`WARN`). |
| `GET /api/documents` | TV3 | Bearer JWT | Trả danh mục metadata (`id, title, classification, department`), **không trả `content`**. |
| `GET /api/documents/{id}` | TV3 | Bearer JWT (+ `X-Demo-IP` tùy chọn) | Gọi `check_doc_access(user, doc)` (sai quyền → ghi log `IDOR_OR_FORBIDDEN` mức `CRITICAL`, trả `403 FORBIDDEN`) → gọi `require_step_up(session, request, doc)` (bị chặn → ghi log `STEP_UP_CHALLENGE` mức `WARN`, trả `403 STEP_UP_REQUIRED`) → hợp lệ thì ghi log `DOC_ACCESS` (`INFO`) và trả nội dung đầy đủ. |
| `GET /api/audit-logs` | TV3 | Bearer JWT (`ADMIN` only) | Khác `ADMIN` → ghi log `UNAUTHORIZED_AUDIT_ACCESS` (`CRITICAL`) và trả `403 FORBIDDEN`. Hỗ trợ lọc `?severity=`, `?action=`, `?username=`, phân trang `?limit=` (mặc định 200) và `?offset=` (mặc định 0), sắp xếp `created_at DESC`. |

### 5.3. Quy tắc Rate-Limit, Lockout & TOTP (TV1)

- **Hai bộ đếm độc lập (điều kiện `OR`):** Theo `username` (`users`) và theo `ip_address = get_client_ip(request)` (`ip_login_attempts`). Tài khoản hoặc IP bị khóa `LOCKOUT_MINUTES = 5` phút ngay khi **một trong hai** bộ đếm đạt `5` lần sai liên tiếp.
- **Lần sai 1 → 4:** Tăng bộ đếm user + IP, ghi log `LOGIN_FAILED` (hoặc `INVALID_TOTP` nếu sai OTP), trả `401`.
- **Lần sai thứ 5:** Kích hoạt khóa 5 phút và ghi log `ACCOUNT_LOCKED`, nhưng **vẫn trả `401`** (`INVALID_CREDENTIALS` hoặc `INVALID_TOTP`).
- **Từ lần thứ 6 trở đi (trong cửa sổ khóa 5 phút):** Chặn ngay **trước khi** kiểm tra mật khẩu (kể cả nhập đúng mật khẩu), ghi log `ACCOUNT_LOCKED` và trả `429 ACCOUNT_LOCKED`.
- **Username không tồn tại:** Vẫn trả `401 INVALID_CREDENTIALS`, vẫn tăng bộ đếm IP và ghi log `LOGIN_FAILED`.
- **TOTP & chống brute-force OTP:** Dùng `pyotp.TOTP(secret).verify(otp_code, valid_window=1)` và **không chặn dùng lại mã OTP trong cùng chu kỳ 30s** để bộ `pytest` chạy liền mạch `2fa/verify` → `login` → `step-up`. Quy tắc khóa kép 5 lần sai (`users OR ip_login_attempts` → khóa `LOCKOUT_MINUTES` phút → `429 ACCOUNT_LOCKED`) áp dụng đồng bộ cho cả OTP tại `POST /api/auth/login`, `POST /api/auth/2fa/verify`, và `POST /api/auth/step-up` (nhập đúng OTP sẽ reset cả 2 bộ đếm sai).

### 5.4. Thứ tự kiểm tra 6 bước cho `POST /api/auth/refresh` (TV2)

1. Không có cookie `refresh_token`, không tìm thấy `SHA-256(cookie)` trong DB, hoặc `ensure_utc(token.expires_at) < utcnow()` → trả `401 TOKEN_EXPIRED`. *(Bắt buộc bọc `ensure_utc(...)` từ `app.utils.time` vì SQLite trả `datetime` naive.)*
2. Truy vấn `RefreshToken` và `UserSession` tương ứng theo `session_id`.
3. **Nếu `session.is_active == False`** → dùng `JSONResponse` xóa cookie (`path="/api/auth"`) và trả **`401 SESSION_REVOKED`**. *(Phải kiểm tra TRƯỚC bước 4; mọi tài liệu PDF cũ ghi ngược lại đều đã lỗi thời.)*
4. **Nếu `session.is_active == True` nhưng `token.is_revoked == True`** → kích hoạt **Reuse Detection**: đặt `is_active = False` cho toàn bộ `sessions` của `user_id`, đặt `is_revoked = True` cho toàn bộ `refresh_tokens` của `user_id`, ghi log `TOKEN_REUSE_DETECTED` (`ALERT`, `CRITICAL`), dùng `JSONResponse` xóa cookie và trả **`401 TOKEN_REUSE_DETECTED`**.
5. Hợp lệ → đánh dấu token cũ `is_revoked = True`, cấp Refresh Token mới cùng `token_family_id` (dùng `issue_refresh_token(...)`), gán `replaced_by_id`, cập nhật `session.last_seen_at = utcnow()`.
6. Trả Access JWT mới + set cookie `refresh_token` mới (`HttpOnly`, `SameSite=Strict`, `path="/api/auth"`, `Secure` theo `COOKIE_SECURE`).

### 5.5. Quy tắc `require_step_up` (Cách A — TV2)

- Lấy `current_ip = get_client_ip(request)` và `current_ua = get_user_agent(request)`.
- **Đổi ngữ cảnh (`current_ip != session.ip_address` hoặc `current_ua != session.user_agent`):** Luôn ném `403 STEP_UP_REQUIRED` ngay lập tức (không tái sử dụng `step_up_verified_at` của ngữ cảnh cũ; mọi tài liệu PDF cũ gộp chung với cửa sổ 180s đều đã lỗi thời).
- **Tài liệu `CONFIDENTIAL` (trên đúng IP/UA phiên gốc):** Kiểm tra `verified_at = ensure_utc(session.step_up_verified_at)` khác `None` và `(utcnow() - verified_at).total_seconds() <= STEP_UP_TTL_SECONDS` (`180s`); quá hạn hoặc `None` thì ném `403 STEP_UP_REQUIRED`.

### 5.6. Chữ ký hàm dùng chung bắt buộc

- `backend/app/utils/request.py` (TV1 sở hữu — TV1, TV2, TV3 bắt buộc import):
  - `get_client_ip(request: Request) -> str` (ưu tiên `X-Demo-IP`, fallback `request.client.host` hoặc `"unknown"`).
  - `get_user_agent(request: Request) -> str` (`request.headers.get("user-agent", "")`).
- `backend/app/utils/time.py` (TV1 sở hữu — TV1, TV2, TV3 bắt buộc import):
  - `utcnow() -> datetime` (UTC timezone-aware).
  - `ensure_utc(dt: datetime | None) -> datetime | None` (chuẩn hóa `datetime` naive đọc từ SQLite sang UTC trước mọi phép trừ/so sánh).
- `backend/app/services/token_service.py` (TV1 dựng sẵn seam chạy được, TV2 giữ nguyên chữ ký/bất biến và hoàn thiện rotate/reuse):
  - `create_session_and_tokens(db: Session, user: User, ip_address: str, user_agent: str) -> tuple[UserSession, str, str]` (trả về `(session, access_token, raw_refresh_token)`, không gọi `db.commit()`).
  - `issue_refresh_token(db: Session, user: User, session: UserSession, *, token_family_id: str | None = None, replaced_by_id: str | None = None) -> tuple[RefreshToken, str]` (dùng chung cho login và rotate).
- `backend/app/services/audit.py` (TV3 viết ruột):
  - `write_audit_log(db: Session, action: str, status: str, severity: str, ip_address: str, user_agent: str, user_id: int | None = None, username: str | None = None, target: str | None = None, detail: str | None = None) -> None`
  - **Cấm tuyệt đối** ghi `totp_secret`, mật khẩu gốc hoặc raw `refresh_token` vào `detail`.
- `backend/app/dependencies.py` (TV2 viết ruột):
  - `get_current_session_user(request: Request, db: Session) -> tuple[User, UserSession]` (kiểm tra JWT **và** `session.is_active == True`).
  - `check_doc_access(user: User, doc: Document) -> bool`
  - `require_step_up(session: UserSession, request: Request, doc: Document) -> None`

### 5.7. Bảng khóa cứng 14 sự kiện `audit_logs`

| `action` | `status` | `severity` | Nguồn ghi & Ngữ cảnh |
| --- | --- | --- | --- |
| `USER_REGISTER` | `SUCCESS` | `INFO` | TV1 (`POST /api/auth/register`) |
| `LOGIN_SUCCESS` | `SUCCESS` | `INFO` | TV1 (`POST /api/auth/login`) |
| `LOGIN_FAILED` | `DENIED` | `WARN` | TV1 (`POST /api/auth/login` sai mật khẩu / user không tồn tại) |
| `INVALID_TOTP` | `DENIED` | `WARN` | TV1 (`login` / `2fa/verify` / `step-up` nhập sai OTP) |
| `ACCOUNT_LOCKED` | `DENIED` | `WARN` | TV1 (kích hoạt khóa ở lần sai thứ 5 và các request bị chặn từ lần 6+) |
| `2FA_ENABLED` | `SUCCESS` | `INFO` | TV1 (`POST /api/auth/2fa/verify` thành công) |
| `STEP_UP_SUCCESS` | `SUCCESS` | `INFO` | TV1 (`POST /api/auth/step-up` thành công) |
| `LOGOUT` | `SUCCESS` | `INFO` | TV2 (`POST /api/auth/logout`) |
| `SESSION_REVOKED` | `SUCCESS` | `WARN` | TV2 (`DELETE /api/sessions/{sid}` thành công) |
| `TOKEN_REUSE_DETECTED` | `ALERT` | `CRITICAL` | TV2 (`POST /api/auth/refresh` phát hiện dùng lại token) |
| `DOC_ACCESS` | `SUCCESS` | `INFO` | TV3 (`GET /api/documents/{id}` hợp lệ) |
| `STEP_UP_CHALLENGE` | `DENIED` | `WARN` | TV3 (`GET /api/documents/{id}` bị chặn `STEP_UP_REQUIRED`) |
| `IDOR_OR_FORBIDDEN` | `DENIED` | `CRITICAL` | TV3 (`GET /api/documents/{id}` sai quyền) & TV2 (`DELETE /api/sessions/{sid}` sai chủ/không phải ADMIN) |
| `UNAUTHORIZED_AUDIT_ACCESS` | `DENIED` | `CRITICAL` | TV3 (`GET /api/audit-logs` không phải ADMIN) |

## 6. Workflow GitHub & Quy trình kiểm thử Black-box

### Nhánh GitHub

- `main`: Nhánh bảo vệ đồ án (chỉ merge từ `dev` khi toàn bộ `pytest` đã xanh).
- `dev`: Nhánh tích hợp hằng ngày.
- **6 nhánh cá nhân:** `feat/tv1-auth`, `feat/tv2-session-authz`, `feat/tv3-docs-audit`, `feat/tv4-fe-user`, `feat/tv5-fe-admin`, `feat/tv6-qa-demo`.
- **Chu kỳ hằng ngày:** `git fetch origin && git merge origin/dev` → code chỉ trong file mình sở hữu → commit & push lên nhánh riêng → mở PR vào **`dev`** trước 22h để TV1 duyệt và merge.

#### 🔒 Luật PR (bắt buộc, không có ngoại lệ)

> **Mọi PR đều phải nhắm vào `dev`. `main` chỉ nhận PR đi ra từ `dev`.**

| Nhánh nguồn | Được mở PR vào | Ghi chú |
| --- | --- | --- |
| `feat/tv1-...` … `feat/tv6-...` | `dev` | Luồng duy nhất cho công việc hằng ngày. |
| `dev` | `main` | Chỉ khi toàn bộ `pytest` xanh và đã hoàn thiện. |
| `feat/tvX-...` | ~~`main`~~ | **CẤM.** Kể cả khi gấp. Kể cả khi chỉ sửa 1 dòng docs. |
| bất kỳ | `feat/tvY-...` (nhánh của người khác) | **CẤM.** Muốn góp ý thì comment hoặc mở PR vào `dev`. |

**Lý do:** `main` là bản bảo vệ đồ án, phải luôn ở trạng thái chạy được đầy đủ. Một PR đi thẳng từ nhánh cá nhân lên `main` sẽ đưa code chưa qua tích hợp vào bản bảo vệ, và khiến TV1 mất khả năng kiểm soát `main` đang chứa gì.

**Cấm bypass branch protection.** Nếu `git push` báo `Bypassed rule violations for refs/heads/main` hoặc tương tự, đó là dấu hiệu bạn đang đi sai luồng — **dừng lại**, không push tiếp, và chuyển sang mở PR vào `dev`.

### Quy trình chạy kiểm thử chuẩn mỗi tối (2 Terminal độc lập — không cần `PYTHONPATH`)

- `tests/test_demo_5_steps.py` chạy theo kiểu **black-box HTTP E2E** tới `http://localhost:8000` (không import trực tiếp từ `backend/app`).

Terminal 1 (tại `<thu-muc-repo>/backend`):

```bash
cd <thu-muc-repo>/backend
python seed.py --reset
uvicorn app.main:app --reload
```

Terminal 2 (tại `<thu-muc-repo>`):

```bash
cd <thu-muc-repo>
pip install -r tests/requirements-test.txt
pytest -q tests/test_demo_5_steps.py
```

## 7. Luật cứng cho AI & Ghi chú phạm vi bảo mật khi bảo vệ

- **Cấm tắt bảo mật để chạy tạm:** Không lưu Access Token/Refresh Token vào `localStorage`/`sessionStorage`; không mở `CORS allow_origins=["*"]` kèm credentials; không bỏ qua kiểm tra `session.is_active` trong `get_current_session_user`; không commit `.env` hay `*.db`.
- **Chống Race Condition ở Frontend:** `frontend/src/api/client.js` (TV4) bắt buộc dùng cờ `isRefreshing` + hàng đợi request để khi nhiều API cùng gặp `401 TOKEN_EXPIRED` chỉ bắn duy nhất 1 lệnh `POST /api/auth/refresh`.
- **5 điểm nêu trong phần Hạn chế & Hướng phát triển khi bảo vệ:** (1) Chưa có mã khôi phục 2FA (*Recovery Codes*) và chưa chặn replay OTP trong cùng chu kỳ 30s; (2) Khóa `totp_secret` bản production cần mã hóa AES-256-GCM với KMS riêng; (3) Cập nhật `session.ip_address`/`user_agent` sau Step-up là thiết kế phục vụ demo đổi ngữ cảnh, bản production nên tách phiên mới hoặc dùng risk-based session binding; (4) Chưa có cửa sổ ân hạn (*grace window*) phía server cho refresh token nhiều tab; (5) Bản production cần HTTPS chuẩn (`COOKIE_SECURE=true`) sau Reverse Proxy tin cậy, và nâng cấp lên Passkeys/WebAuthn + DPoP để chống AiTM Phishing & Infostealer.

## 8. Tiêu chí nghiệm thu: 5 Kịch bản Demo bắt buộc phải xanh

1. **Đăng nhập, Lockout & 2FA:** Thử sai mật khẩu 5 lần (`401`) → lần 6 bị khóa (`429 ACCOUNT_LOCKED`). Đăng nhập `truongphong` → `2fa/setup` quét QR → `2fa/verify` → đăng nhập lại không OTP (`200 {"requires_2fa": true}`) → đăng nhập kèm OTP (`200`).
2. **Step-up Authentication:** `truongphong` mở `doc_2` (`INTERNAL/SALES`) → `200`; mở `doc_3` (`CONFIDENTIAL/SALES`) → `403 STEP_UP_REQUIRED` → nhập OTP qua `/auth/step-up` → mở lại `doc_3` thành công (`200`); gửi tiếp request kèm `X-Demo-IP` hoặc `User-Agent` khác → bị đòi lại `403 STEP_UP_REQUIRED`.
3. **Đánh cắp phiên (Token Theft):** Sao chép `RT_1` cũ → nạn nhân xoay vòng sang `RT_2` + `AT_2` → kẻ tấn công gửi lại `RT_1` vào `/auth/refresh` → `401 TOKEN_REUSE_DETECTED` + log `CRITICAL` → cả `RT_2` lẫn `AT_2` của nạn nhân lập tức bị từ chối với `401 SESSION_REVOKED`.
4. **Leo thang đặc quyền (IDOR):** `nhanvien` gọi `GET /api/documents/4`, `GET /api/audit-logs`, hoặc `DELETE /api/sessions/{sid_khac}` → đều bị chặn `403 FORBIDDEN` và ghi log `CRITICAL`.
5. **Truy vết & Thu hồi phiên:** `admin` mở trang Audit Log hiển thị đầy đủ vết thời gian thực của 4 bước trên (tô đỏ `CRITICAL`) và thu hồi từ xa một phiên đang hoạt động.

## 9. Mẫu Prompt giao việc cho AI (TV2 – TV6)

```text
TRƯỚC TIÊN hãy chạy: git fetch origin --prune && git checkout feat/tvX-... && git merge origin/dev.
Sau đó đọc kỹ AGENTS.md, PROJECT_SPEC.md (Bản chốt cuối v3 — ghi đè mọi tài liệu PDF cũ), và các file models.py, schemas.py, dependencies.py, utils/request.py, utils/time.py, services/token_service.py hiện có trong repo.
Tôi là [TV2 / TV3 / TV4 / TV5 / TV6], đang làm việc trên nhánh riêng [feat/tvX-...].
Nhiệm vụ của tôi CHỈ là cài đặt đầy đủ logic cho các file tôi sở hữu ở Mục 3: [liệt kê file].

Ràng buộc bắt buộc:
1. TUYỆT ĐỐI không sửa models.py, schemas.py, main.py, config.py, database.py, utils/request.py, utils/time.py, .env.example, AGENTS.md hay file của thành viên khác.
2. Không thêm thư viện ngoài backend/requirements.txt (riêng TV6 tự quản lý tests/requirements-test.txt).
3. Import get_client_ip/get_user_agent từ app.utils.request và utcnow/ensure_utc từ app.utils.time (luôn bọc ensure_utc() khi so sánh datetime đọc từ SQLite); ghi log đúng tên 14 action/status/severity ở Mục 5.7.
4. Tuân thủ chính xác thứ tự 6 bước /auth/refresh (session.is_active==False -> SESSION_REVOKED TRƯỚC token.is_revoked==True -> TOKEN_REUSE_DETECTED; dùng JSONResponse xóa cookie khi trả 401), chữ ký 3 tham số require_step_up(session, request, doc) theo Cách A (đổi IP/UA luôn đòi OTP ngay), GET /api/sessions điền is_current & username, GET /api/audit-logs hỗ trợ limit/offset, và định dạng lỗi top-level {"error_code", "message"}.
5. Contract Frontend TV4–TV5: frontend/src/api/client.js export default api (baseURL: "/api", withCredentials: true); AuthContext.jsx expose useAuth() trả về tối thiểu { user, accessToken, logout } (lưu RAM, cấm localStorage/sessionStorage).
6. Tuân thủ nghiêm ngặt luật bảo mật ở Mục 7 và luật PR ở Mục 6 (chỉ mở PR vào dev, cấm PR thẳng vào main).
```
