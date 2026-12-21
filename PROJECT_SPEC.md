## 1. Bối cảnh, Mục tiêu & Phạm vi hệ thống

* **Tên đề tài:** Mini-IAM & Secure Document Portal — Hệ thống xác thực danh tính đa nhân tố và kiểm soát truy cập theo ngữ cảnh cho cổng quản lý tài liệu nội bộ.
* **Quy mô & Thời hạn:** Nhóm 6 sinh viên, hoàn thiện trong 7 ngày; giữ nghiệp vụ tối giản (3–4 màn hình chính, 1 dịch vụ API) để dồn toàn bộ chiều sâu vào vòng đời bảo mật định danh: *Định danh $\rightarrow$ Xác thực đa lớp $\rightarrow$ Quản lý phiên chống đánh cắp $\rightarrow$ Xác thực nâng cao theo ngữ cảnh (Step-up) $\rightarrow$ Giám sát & Truy vết*.
* **Bài toán nghiệp vụ:** Quản lý và tra cứu tài liệu nội bộ chia theo 3 mức độ bảo mật (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`) và theo đơn vị sở hữu (`department`). Người dùng chỉ xem được tài liệu khi thỏa đồng thời vai trò (RBAC), thuộc tính tài nguyên (ABAC) và ngữ cảnh xác thực tại thời điểm truy cập.



---

## 2. Công nghệ bắt buộc (Locked Tech Stack)

Không thành viên hoặc AI nào được tự ý đổi công nghệ hay thêm thư viện ngoài danh sách sau:

* **Backend:** Python 3.11+, `FastAPI`, `Uvicorn`, `SQLAlchemy 2.0`, `Pydantic v2`, cơ sở dữ liệu `SQLite` (`./data/app.db`, không bắt buộc Redis để tránh lỗi cài đặt giữa 6 máy).
* **Thư viện bảo mật Backend:** `argon2-cffi` (băm mật khẩu), `pyotp` (TOTP 6 số), `qrcode[pil]` (sinh QR Base64), `PyJWT` (ký/xác minh JWT HS256), `python-dotenv`.
* **Frontend:** `React 18` + `Vite`, `axios`, `react-router-dom` (CSS tối giản hoặc Tailwind).
* **Khắc phục lỗi Cookie/CORS:** Cấu hình `vite.config.js` proxy toàn bộ `/api` sang `http://localhost:8000` để Frontend và Backend chạy cùng nguồn (*same-origin*), đảm bảo trình duyệt gửi cookie `HttpOnly; SameSite=Strict` mượt mà.

---

## 3. Cấu trúc thư mục & Quyền sở hữu file theo 6 nhánh GitHub

Mỗi người sở hữu một nhánh riêng và **chỉ được phép chỉnh sửa các tệp trong phạm vi nhánh của mình** để triệt tiêu xung đột Git khi ghép bài:

```text
mini-iam-portal/
├── PROJECT_SPEC.md               # Tệp này (Bất biến, Tech Lead cập nhật nếu đổi hợp đồng)
├── .env.example                  # Khóa tên biến môi trường chung
├── docker-compose.yml            # TV3 sở hữu
├── backend/
│   ├── requirements.txt          # Khóa sẵn từ Ngày 1 (TV1)
│   ├── seed.py                   # TV3 sở hữu (tạo 3 user + 4 tài liệu mẫu cố định)
│   └── app/
│       ├── main.py               # TV1 sở hữu (gắn routers, CORS/middleware)
│       ├── config.py             # TV1 sở hữu (đọc .env)
│       ├── database.py           # TV1 sở hữu (SQLAlchemy engine + SessionLocal)
│       ├── models.py             # TV1 sở hữu (KHÓA CỨNG từ Ngày 1)
│       ├── schemas.py            # TV1 sở hữu (KHÓA CỨNG từ Ngày 1)
│       ├── dependencies.py       # TV1 tạo chữ ký rỗng (stub), TV2 viết ruột logic
│       ├── utils/
│       │   ├── __init__.py       # TV1 sở hữu
│       │   └── request.py        # TV1 sở hữu (get_client_ip, get_user_agent dùng chung TV1–TV3)
│       ├── routers/
│       │   ├── auth.py           # TV1 sở hữu
│       │   ├── sessions.py       # TV2 sở hữu
│       │   ├── documents.py      # TV3 sở hữu
│       │   └── audit.py          # TV3 sở hữu
│       └── services/
│           ├── auth_service.py   # TV1 sở hữu (Argon2id, TOTP, Rate Limit)
│           ├── token_service.py  # TV2 sở hữu (JWT, Refresh Rotation, Reuse Detection, RBAC+ABAC)
│           └── audit.py          # TV1 tạo stub write_audit_log(), TV3 viết ruột logic
├── frontend/
│   ├── package.json              # Khóa sẵn từ Ngày 1 (TV4)
│   ├── vite.config.js            # TV3/TV4 cấu hình proxy /api -> localhost:8000
│   └── src/
│       ├── App.jsx               # TV4 dựng khung router sẵn từ Ngày 1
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
│   └── test_demo_5_steps.py      # TV6 sở hữu (black-box HTTP E2E tới http://localhost:8000)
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

---

## 4. Lược đồ Cơ sở dữ liệu (`models.py` — Khóa cứng `snake_case`, đủ 6 bảng)

1. **`users`**: `id` (PK), `username` (unique), `password_hash` (Argon2id), `role` (`STAFF` | `MANAGER` | `ADMIN`), `department` (`SALES` | `IT_SEC`), `totp_secret` (nullable), `is_2fa_enabled` (bool, default `False`), `failed_login_attempts` (int, default `0`), `locked_until` (DateTime, nullable), `created_at`.
2. **`sessions`**: `id` (UUID string PK), `user_id` (FK), `ip_address` (str), `user_agent` (str), `is_active` (bool, default `True`), `step_up_verified_at` (DateTime, nullable), `created_at`, `last_seen_at`.
3. **`refresh_tokens`**: `id` (UUID string PK), `user_id` (FK), `session_id` (FK), `token_family_id` (UUID string), `token_hash` (SHA-256 hex, unique), `is_revoked` (bool, default `False`), `replaced_by_id` (UUID string, nullable), `expires_at` (DateTime), `created_at`.
4. **`documents`**: `id` (PK), `title` (str), `content` (text), `classification` (`PUBLIC` | `INTERNAL` | `CONFIDENTIAL`), `department` (`ALL` | `SALES` | `IT_SEC`), `created_at`.
5. **`audit_logs`**: `id` (PK), `user_id` (FK, nullable), `username` (str, nullable), `action` (str), `target` (str, nullable), `status` (`SUCCESS` | `DENIED` | `ALERT`), `severity` (`INFO` | `WARN` | `CRITICAL`), `ip_address` (str), `user_agent` (str), `detail` (str, nullable), `created_at` (UTC). *(**Cấm tuyệt đối** ghi `totp_secret`, mật khẩu gốc hoặc raw `refresh_token` vào `detail`.)*
6. **`ip_login_attempts`**: `ip_address` (str PK), `failed_attempts` (int, default `0`), `locked_until` (DateTime, nullable), `updated_at` (DateTime). *(TV3 xóa sạch bảng này trong `seed.py --reset`.)*

### Dữ liệu mẫu cố định (`seed.py` — TV3)

* **3 Tài khoản** (mật khẩu chung `Pass@1234` băm Argon2id, `is_2fa_enabled=False` lúc khởi tạo):
* `nhanvien` (`role=STAFF`, `department=SALES`)
* `truongphong` (`role=MANAGER`, `department=SALES`)
* `admin` (`role=ADMIN`, `department=IT_SEC`)


* **4 Tài liệu mẫu:**
* `id=1`: `PUBLIC`, `department=ALL` — *"Nội quy an toàn thông tin chung"*
* `id=2`: `INTERNAL`, `department=SALES` — *"Báo cáo kinh doanh Quý 4"*
* `id=3`: `CONFIDENTIAL`, `department=SALES` — *"Hợp đồng đối tác chiến lược"* (chỉ `MANAGER` phòng `SALES` hoặc `ADMIN`, bắt buộc Step-up OTP)
* `id=4`: `CONFIDENTIAL`, `department=IT_SEC` — *"Tài liệu cấu hình mật mã hệ thống"* (chỉ `ADMIN`, dùng cho TV6 demo tấn công IDOR từ tài khoản `nhanvien`/`truongphong`).



---

## 5. Hợp đồng API & Quy tắc Bảo mật (`API_CONTRACT.md`)

**Định dạng lỗi thống nhất (mọi lỗi 4xx/5xx):**

**Định dạng lỗi thống nhất (3 exception handler trong `main.py` — top-level, không bọc `detail`):**
1. `HTTPException` handler: nếu `exc.detail` là `dict` có `error_code` và `message` thì trả thẳng ở top-level; ngược lại trả `{"error_code": "HTTP_ERROR", "message": str(exc.detail)}`.
2. `RequestValidationError` handler (`status_code=422`): trả `{"error_code": "VALIDATION_ERROR", "message": "Dữ liệu đầu vào không hợp lệ"}`.
3. Unhandled `Exception` handler (`status_code=500`): trả `{"error_code": "INTERNAL_SERVER_ERROR", "message": "Lỗi hệ thống nội bộ"}` (không lộ stack trace).

**Danh sách `error_code` khóa cứng:**
`INVALID_CREDENTIALS` (`401`), `ACCOUNT_LOCKED` (`429`), `INVALID_TOTP` (`401`), `TOKEN_EXPIRED` (`401`), `SESSION_REVOKED` (`401`), `TOKEN_REUSE_DETECTED` (`401`), `STEP_UP_REQUIRED` (`403`), `FORBIDDEN` (`403`).

> Đã bỏ `TOTP_REQUIRED` khỏi danh sách `error_code`: khi user đã bật 2FA mà `POST /api/auth/login` không gửi `otp_code`, API trả thẳng HTTP `200` với body `{"requires_2fa": true}` (không cấp token, không tăng bộ đếm đăng nhập sai).

### Quy tắc Rate-Limit & Khóa cứng Lockout (`users` OR `ip_login_attempts`)

* Áp dụng đồng thời 2 bộ đếm độc lập: theo `username` (bảng `users`) và theo `ip_address = get_client_ip(request)` (bảng `ip_login_attempts`).
* Tài khoản hoặc IP bị khóa `LOCKOUT_MINUTES = 5` phút ngay khi **một trong hai** đạt `MAX_FAILED_LOGIN_ATTEMPTS = 5` lần sai liên tiếp (điều kiện `OR`).
* **Lần sai 1 → 4:** Tăng bộ đếm user + IP, ghi log `LOGIN_FAILED` (`DENIED`, `WARN`) hoặc `INVALID_TOTP` (`DENIED`, `WARN`) nếu sai OTP, trả `401 INVALID_CREDENTIALS` (hoặc `401 INVALID_TOTP`).
* **Lần sai thứ 5:** Kích hoạt khóa 5 phút và ghi log `ACCOUNT_LOCKED` (`DENIED`, `WARN`), nhưng **vẫn trả lỗi xác thực tương ứng** (`401 INVALID_CREDENTIALS` hoặc `401 INVALID_TOTP`).
* **Từ lần thứ 6 trở đi (trong cửa sổ khóa 5 phút):** Chặn ngay **trước khi** kiểm tra mật khẩu (kể cả nhập đúng mật khẩu), ghi log `ACCOUNT_LOCKED` (`DENIED`, `WARN`) và trả `429 ACCOUNT_LOCKED`.
* **Username không tồn tại:** Vẫn trả `401 INVALID_CREDENTIALS` (chống dò tài khoản), tăng bộ đếm IP trong `ip_login_attempts` và ghi log `LOGIN_FAILED` (lần 5 kích hoạt khóa IP + ghi `ACCOUNT_LOCKED`; lần 6+ trả `429 ACCOUNT_LOCKED`).
* **Mở khóa & Reset:** Hết 5 phút tự động hết khóa; khi đăng nhập thành công reset cả `users.failed_login_attempts`/`locked_until` lẫn `ip_login_attempts.failed_attempts`/`locked_until` về `0`/`None`.

### Danh sách Endpoint & Chủ sở hữu

| Method & URL | Chủ sở hữu | Input / Cookie | Output & Logic bảo mật bắt buộc |
| --- | --- | --- | --- |
| `POST /api/auth/register` | TV1 | `{username, password, role, department}` | Băm mật khẩu `Argon2id`. Tạo user, ghi log `USER_REGISTER` (`SUCCESS`, `INFO`). |
| `POST /api/auth/login` | TV1 | `{username, password, otp_code?}` | Áp dụng quy tắc Rate-Limit & Lockout (`users` OR `ip_login_attempts`) ở trên qua `get_client_ip(request)`. Bật 2FA thiếu `otp_code` → `200 {"requires_2fa": true}` (không tăng đếm sai, chưa cấp token). Sai OTP → `401 INVALID_TOTP`, tăng đếm sai, ghi `INVALID_TOTP` (`DENIED`, `WARN`; lần 5 kích hoạt khóa + ghi `ACCOUNT_LOCKED`). Đúng hết → reset cả 2 bộ đếm, tạo Session + Access JWT + set cookie `refresh_token` (`HttpOnly`, `SameSite=Strict`, `path="/api/auth"`), ghi log `LOGIN_SUCCESS` (`SUCCESS`, `INFO`). |
| `POST /api/auth/2fa/setup` | TV1 | Bearer JWT | Chỉ sinh và lưu tạm `totp_secret`, **giữ nguyên `is_2fa_enabled = False`**, trả `{secret, qr_base64}` (`data:image/png;base64,...`). |
| `POST /api/auth/2fa/verify` | TV1 | Bearer JWT + `{otp_code}` | Xác minh OTP (`valid_window=1`, không chặn phát lại trong 30s). Đúng → bật `is_2fa_enabled = True`, ghi log `2FA_ENABLED` (`SUCCESS`, `INFO`). Sai → `401 INVALID_TOTP`, giữ `is_2fa_enabled = False`, ghi log `INVALID_TOTP` (`DENIED`, `WARN`). |
| `POST /api/auth/step-up` | TV1/TV2 | Bearer JWT + `{otp_code}` | Chưa bật 2FA → `403 FORBIDDEN` yêu cầu bật 2FA. Sai OTP → `401 INVALID_TOTP`, ghi log `INVALID_TOTP` (`DENIED`, `WARN`). Đúng OTP → cập nhật **đồng thời** `session.step_up_verified_at = utcnow()`, `session.ip_address = get_client_ip(request)` và `session.user_agent = get_user_agent(request)` (chống vòng lặp vô hạn), ghi log `STEP_UP_SUCCESS` (`SUCCESS`, `INFO`). |
| `POST /api/auth/refresh` | TV2 | Cookie `refresh_token` | **Thứ tự kiểm tra 6 bước bắt buộc:** (1) Không có cookie `refresh_token`, không tìm thấy `SHA-256(cookie)` trong DB, hoặc `token.expires_at < utcnow()` → `401 TOKEN_EXPIRED`. (2) Truy vấn `RefreshToken` và `UserSession` tương ứng theo `session_id`. (3) **Nếu `session.is_active == False`** → xóa cookie và trả **`401 SESSION_REVOKED`** *(check trước `token.is_revoked` để `RT_2` của nạn nhân sau sự cố/logout trả đúng `SESSION_REVOKED`)*. (4) **Nếu `session.is_active == True` nhưng `token.is_revoked == True`** → **Reuse Detection**: đặt `is_active = False` cho toàn bộ `sessions` của `user_id`, `is_revoked = True` cho toàn bộ `refresh_tokens` của `user_id`, ghi log `TOKEN_REUSE_DETECTED` (`ALERT`, `CRITICAL`), xóa cookie và trả **`401 TOKEN_REUSE_DETECTED`**. (5) Hợp lệ → đánh dấu token cũ `is_revoked = True`, cấp token mới cùng `token_family_id`, gán `replaced_by_id`, cập nhật `session.last_seen_at = utcnow()`. (6) Trả Access JWT mới + set cookie `refresh_token` mới (`HttpOnly`, `SameSite=Strict`, `path="/api/auth"`, `Secure` theo `COOKIE_SECURE`). |
| `POST /api/auth/logout` | TV2 | Bearer JWT + Cookie | Thu hồi session hiện tại + refresh token tương ứng, xóa cookie, ghi log `LOGOUT` (`SUCCESS`, `INFO`). |
| `GET /api/sessions` | TV2 | Bearer JWT | Trả danh sách các phiên đang hoạt động của chính user (nếu `ADMIN` có thể truyền `?all=true`). |
| `DELETE /api/sessions/{sid}` | TV2 | Bearer JWT | Thu hồi phiên `sid` (chỉ chính chủ hoặc `ADMIN`), vô hiệu hóa mọi refresh token của phiên đó, ghi log `SESSION_REVOKED` (`SUCCESS`, `WARN`). Nếu xóa phiên user khác/không phải ADMIN → `403 FORBIDDEN`, ghi log `IDOR_OR_FORBIDDEN` (`DENIED`, `CRITICAL`). |
| `GET /api/documents` | TV3 | Bearer JWT | Trả danh mục metadata (`id, title, classification, department`) để hiển thị danh sách (chưa trả `content`). |
| `GET /api/documents/{id}` | TV3 | Bearer JWT (+ Header `X-Demo-IP` tùy chọn) | Gọi `check_doc_access(user, doc)` (sai quyền → ghi log `IDOR_OR_FORBIDDEN` mức `CRITICAL` và trả `403 FORBIDDEN`). Gọi `require_step_up(session, request, doc)` (không thỏa → ghi log `STEP_UP_CHALLENGE` (`DENIED`, `WARN`) và trả `403 STEP_UP_REQUIRED`). Hợp lệ → ghi log `DOC_ACCESS` (`SUCCESS`, `INFO`). |
| `GET /api/audit-logs` | TV3 | Bearer JWT (`ADMIN` only) | Trả danh sách log mới nhất, hỗ trợ lọc `?severity=CRITICAL&action=...` để FE tô đỏ cảnh báo. Không phải `ADMIN` → `403 FORBIDDEN`, ghi log `UNAUTHORIZED_AUDIT_ACCESS` (`DENIED`, `CRITICAL`). |

> **Lưu ý cài đặt bắt buộc cho TV2 (tránh rớt header xóa cookie ở nhánh `401`):** Ở bước 3 (`SESSION_REVOKED`) và bước 4 (`TOKEN_REUSE_DETECTED`), **không** gọi `response.delete_cookie(...)` rồi `raise HTTPException(...)`. Phải tạo trực tiếp `resp = JSONResponse(status_code=401, content={"error_code": ..., "message": ...})`, gọi `resp.delete_cookie("refresh_token", path="/api/auth")` rồi `return resp`.

### Bảng khóa cứng 14 sự kiện `action`, `status`, `severity` cho `audit_logs`

*(Mọi `created_at` lưu giờ UTC. Cấm tuyệt đối ghi `totp_secret`, mật khẩu gốc hoặc raw `refresh_token` vào `detail`.)*

| `action` | `status` | `severity` | Nguồn ghi & Ngữ cảnh |
| :--- | :--- | :--- | :--- |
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

### Chữ ký hàm dùng chung bắt buộc (Khóa từ Ngày 1)

* Trong `backend/app/utils/request.py` (TV1 sở hữu — TV1, TV2, TV3 bắt buộc import từ đây):
`get_client_ip(request: Request) -> str` (ưu tiên `X-Demo-IP` → `request.client.host` → `"unknown"`).
`get_user_agent(request: Request) -> str` (`request.headers.get("user-agent", "")`).
* Trong `backend/app/services/audit.py` (TV1 tạo khung, TV3 viết ruột):
`write_audit_log(db: Session, action: str, status: str, severity: str, ip_address: str, user_agent: str, user_id: int | None = None, username: str | None = None, target: str | None = None, detail: str | None = None) -> None`
* Trong `backend/app/dependencies.py` (TV1 tạo khung, TV2 viết ruột):
`get_current_session_user(request: Request, db: Session) -> tuple[User, UserSession]` (xác minh JWT **và** kiểm tra `session.is_active == True` trong DB).
`check_doc_access(user: User, doc: Document) -> bool`
`require_step_up(session: UserSession, request: Request, doc: Document) -> None` (**Cách A:** kiểm tra `current_ip != session.ip_address` hoặc `current_ua != session.user_agent` → luôn ném `403 STEP_UP_REQUIRED`; nếu `doc.classification == "CONFIDENTIAL"` trên đúng ngữ cảnh phiên gốc thì kiểm tra `step_up_verified_at != None` và `<= STEP_UP_TTL_SECONDS`).

---

## 6. Workflow GitHub: Mỗi người 1 nhánh riêng

### Cấu trúc nhánh

* `main`: Nhánh bảo vệ đồ án (chỉ merge từ `dev` khi toàn bộ 5 bước demo đã xanh).
* `dev`: Nhánh tích hợp hằng ngày.
* **6 nhánh cá nhân** (tạo từ `dev`):
1. `feat/tv1-auth` (TV1 — Tech Lead + Auth/2FA)
2. `feat/tv2-session-authz` (TV2 — JWT/Rotation/RBAC+ABAC/Step-up)
3. `feat/tv3-docs-audit` (TV3 — Documents/Audit/Seed/Docker)
4. `feat/tv4-fe-user` (TV4 — `client.js`, Login, 2FA, Docs, Step-up Modal)
5. `feat/tv5-fe-admin` (TV5 — Sessions Page, Audit Logs Dashboard)
6. `feat/tv6-qa-demo` (TV6 — Tests, Postman, Báo cáo, Slide)



### Quy trình thao tác bắt buộc mỗi ngày

1. **Ngày 1 (Chỉ TV1 làm trước):** Khởi tạo repo, đẩy khung dự án + `PROJECT_SPEC.md` + `models.py` + `schemas.py` + các file stub lên `main`, sau đó tạo nhánh `dev` từ `main`.
2. **Tạo nhánh cá nhân (Cả 6 người làm 1 lần duy nhất):**
```bash
git clone <repo-url>
git checkout dev
git pull origin dev
git checkout -b feat/tvX-ten-nhanh

```


3. **Chu kỳ code hằng ngày (Trước khi code $\rightarrow$ Code $\rightarrow$ Commit lên nhánh riêng):**
```bash
# Bước A: Đồng bộ code mới nhất từ nhánh dev vào nhánh của mình trước khi mở AI code
git fetch origin
git merge origin/dev

# Bước B: Code chỉ trong các file mình sở hữu -> Tự chạy test cục bộ

# Bước C: Kiểm tra không sửa nhầm file người khác rồi commit & push lên ĐÚNG nhánh riêng
git status
git add <cac-file-cua-minh>
git commit -m "feat(tvX): mo ta ngan tinh nang vua xong"
git push -u origin feat/tvX-ten-nhanh

```


4. **Chốt ghép nối 22h hằng ngày:** Mỗi người mở 1 **Pull Request (PR)** từ `feat/tvX-...` vào `dev`. TV1 duyệt nhanh (chỉ kiểm tra không đụng file chéo, không lộ lỗi bảo mật) rồi bấm Merge. Sau khi merge xong, TV6 kéo `dev` về chạy bộ test tự động 5 bước; bước nào đỏ thì 2 người giữ đầu vào – đầu ra sửa ngay trên nhánh riêng rồi push lại.

---

## 7. Luật cứng cho AI & Các bẫy kỹ thuật phải tránh

Mọi thành viên bắt buộc giữ các luật này khi dùng AI hỗ trợ:

* **Cấm AI tự ý tắt bảo mật để "làm cho chạy được":** Không lưu Access Token hay Refresh Token vào `localStorage`/`sessionStorage`; không dùng `CORS allow_origins=["*"]` kèm credentials; không bỏ qua kiểm tra `session.is_active` trong `get_current_session_user`.
* **Chống lỗi đồng thời (Race Condition) khi Refresh Token:** Trong `frontend/src/api/client.js`, TV4 phải viết interceptor có biến hàng đợi (`isRefreshing` + queue) để khi 2 request cùng gặp `401 TOKEN_EXPIRED`, Frontend chỉ gửi **duy nhất 1 lệnh** `POST /api/auth/refresh`, tránh tự kích hoạt nhầm cơ chế *Token Reuse Detection*.
* **Demo đổi ngữ cảnh & Rate-Limit trên `localhost`:** TV1, TV2, TV3 bắt buộc import `get_client_ip` và `get_user_agent` từ `app.utils.request` (ưu tiên `X-Demo-IP` → `request.client.host` → `"unknown"`). Nhờ vậy TV6 có thể truyền `X-Demo-IP` riêng ở Kịch bản 1 (Brute-force) mà không khóa `127.0.0.1` của các kịch bản chạy sau, và khi demo chỉ cần đổi `User-Agent` hoặc `X-Demo-IP` là kích hoạt ngay Step-up Auth.
* **Xác minh TOTP cho kiểm thử liền mạch:** Dùng `pyotp.TOTP(secret).verify(otp_code, valid_window=1)` và **không chặn dùng lại mã OTP trong cùng chu kỳ 30s** để bộ `pytest` chạy liền mạch `2fa/verify` → `login` → `step-up`.
* **Quy trình kiểm thử black-box HTTP (mỗi tối sau 22h, 2 Terminal độc lập):** Giữ sạch `backend/requirements.txt` (TV1); TV6 tự quản lý `tests/requirements-test.txt` (`pytest`, `httpx`, `pyotp`). `tests/test_demo_5_steps.py` chạy E2E tới `http://localhost:8000` (không import `backend/app`, không cần `PYTHONPATH`): Terminal 1 (`<repo>/backend`) chạy `python seed.py --reset` rồi `uvicorn app.main:app --reload`; Terminal 2 (`<repo>`) chạy `pip install -r tests/requirements-test.txt` rồi `pytest -q tests/test_demo_5_steps.py`.
* **Khóa tính năng (Feature Freeze) tối Ngày 5:** Ngày 6 chỉ sửa lỗi biên, đóng gói script reset DB sạch (`python seed.py --reset`), quay video dự phòng 1080p và lắp ráp Slide từ ảnh chụp thật của từng thành viên; Ngày 7 tổng duyệt đúng 15 phút (3 phút kiến trúc – 9 phút demo 5 bước – 3 phút đánh giá thực tế & hướng phát triển).
* **6 điểm nêu thẳng trong phần Hạn chế & Hướng phát triển (khi bảo vệ):** (1) Chưa có mã khôi phục 2FA (*Recovery Codes*) khi mất điện thoại; (2) Khóa `totp_secret` trong DB bản production cần mã hóa AES-256-GCM với KMS riêng; (3) Cần cửa sổ ân hạn (*grace window*) ở server nếu người dùng mở nhiều tab trình duyệt đồng thời; (4) Triển khai thật cần HTTPS chuẩn (`COOKIE_SECURE=true`) sau Reverse Proxy tin cậy; (5) Bản production cần chặn phát lại mã OTP trong cùng cửa sổ 30s (lưu OTP/step đã dùng); (6) Việc cập nhật `ip_address` và `user_agent` của phiên sau Step-up là thiết kế có chủ đích cho demo đồ án — production nên tách phiên mới hoặc áp dụng *risk-based session binding*.

---

## 8. Tiêu chí nghiệm thu: 5 Kịch bản Demo bắt buộc phải xanh

1. **Đăng nhập & 2FA:** Tài khoản `truongphong` đăng nhập $\rightarrow$ vào trang 2FA quét mã QR bằng điện thoại $\rightarrow$ xác minh OTP $\rightarrow$ đăng xuất và đăng nhập lại (thử nhập sai mật khẩu 5 lần để kích hoạt khóa `429 ACCOUNT_LOCKED`, sau đó đăng nhập đúng kèm mã OTP 6 số).
2. **Step-up Authentication:** Dùng `truongphong` mở `doc_2` (*Nội bộ / SALES*) $\rightarrow$ mở ngay lập tức; bấm mở `doc_3` (*Mật / SALES*) $\rightarrow$ nhận `403 STEP_UP_REQUIRED`, bật popup yêu cầu nhập lại OTP điện thoại $\rightarrow$ nhập đúng mới hiện nội dung.
3. **Mô phỏng đánh cắp phiên (Token Theft):** TV6 sao chép cookie `refresh_token` cũ của `truongphong`. Sau khi trình duyệt đã xoay vòng sang token mới, TV6 dùng Postman gửi lại `refresh_token` cũ vào `/api/auth/refresh` $\rightarrow$ hệ thống trả `401 TOKEN_REUSE_DETECTED`, hủy toàn bộ phiên khiến trình duyệt người dùng thật bị đá văng ngay lập tức, đồng thời sinh bản ghi `CRITICAL` trong Audit Log.
4. **Mô phỏng leo thang đặc quyền (IDOR):** TV6 dùng Access Token của `nhanvien` gọi thẳng `GET /api/documents/4` (tài liệu `CONFIDENTIAL` của `IT_SEC`) $\rightarrow$ hệ thống chặn với `403 FORBIDDEN` và ghi log cảnh báo `CRITICAL`.
5. **Truy vết & Thu hồi phiên:** Đăng nhập `admin`, mở trang Audit Log hiển thị đầy đủ vết thời gian thực của 4 bước trên (tô đỏ các dòng `CRITICAL` kèm IP, User-Agent, thời điểm) và bấm thu hồi từ xa một phiên đang hoạt động.

