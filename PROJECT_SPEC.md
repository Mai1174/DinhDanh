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
├── tests/test_demo_5_steps.py    # TV6 sở hữu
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

## 4. Lược đồ Cơ sở dữ liệu (`models.py` — Khóa cứng `snake_case`)

1. **`users`**: `id` (PK), `username` (unique), `password_hash` (Argon2id), `role` (`STAFF` | `MANAGER` | `ADMIN`), `department` (`SALES` | `IT_SEC`), `totp_secret` (nullable), `is_2fa_enabled` (bool, default `False`), `failed_login_attempts` (int, default `0`), `locked_until` (DateTime, nullable), `created_at`.
2. **`sessions`**: `id` (UUID string PK), `user_id` (FK), `ip_address` (str), `user_agent` (str), `is_active` (bool, default `True`), `step_up_verified_at` (DateTime, nullable), `created_at`, `last_seen_at`.
3. **`refresh_tokens`**: `id` (UUID string PK), `user_id` (FK), `session_id` (FK), `token_family_id` (UUID string), `token_hash` (SHA-256 hex, unique), `is_revoked` (bool, default `False`), `replaced_by_id` (UUID string, nullable), `expires_at` (DateTime), `created_at`.
4. **`documents`**: `id` (PK), `title` (str), `content` (text), `classification` (`PUBLIC` | `INTERNAL` | `CONFIDENTIAL`), `department` (`ALL` | `SALES` | `IT_SEC`), `created_at`.
5. **`audit_logs`**: `id` (PK), `user_id` (FK, nullable), `username` (str, nullable), `action` (str), `target` (str, nullable), `status` (`SUCCESS` | `DENIED` | `ALERT`), `severity` (`INFO` | `WARN` | `CRITICAL`), `ip_address` (str), `user_agent` (str), `detail` (str, nullable), `created_at`.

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

```json
{ "error_code": "MÃ_LỖI_CỐ_ĐỊNH", "message": "Mô tả ngắn bằng tiếng Việt" }

```

**Danh sách `error_code` khóa cứng:**
`INVALID_CREDENTIALS` (`401`), `ACCOUNT_LOCKED` (`429`), `TOTP_REQUIRED` (`200` kèm `temp_token` hoặc `403`), `INVALID_TOTP` (`401`), `TOKEN_EXPIRED` (`401`), `SESSION_REVOKED` (`401`), `TOKEN_REUSE_DETECTED` (`401`), `STEP_UP_REQUIRED` (`403`), `FORBIDDEN` (`403`).

### Danh sách Endpoint & Chủ sở hữu

| Method & URL | Chủ sở hữu | Input / Cookie | Output & Logic bảo mật bắt buộc |
| --- | --- | --- | --- |
| `POST /api/auth/register` | TV1 | `{username, password, role, department}` | Băm mật khẩu `Argon2id`. Tạo user, ghi log `USER_REGISTER` (`INFO`). |
| `POST /api/auth/login` | TV1 | `{username, password, otp_code?}` | Kiểm tra `locked_until` + đếm sai theo user & IP (sai 5 lần khóa 5 phút $\rightarrow$ `429 ACCOUNT_LOCKED`, log `WARN`). Nếu bật 2FA mà thiếu `otp_code` $\rightarrow$ trả `{"requires_2fa": true}`. Đúng hết $\rightarrow$ gọi TV2 tạo Session + Access JWT + set cookie `refresh_token` (`HttpOnly`, `SameSite=Strict`, `path="/api/auth"`). |
| `POST /api/auth/2fa/setup` | TV1 | Bearer JWT | Sinh `totp_secret` mới, trả `{secret, qr_base64}` để quét bằng Google Authenticator. |
| `POST /api/auth/2fa/verify` | TV1 | Bearer JWT + `{otp_code}` | Xác minh OTP hợp lệ $\rightarrow$ bật `is_2fa_enabled=True`, ghi log `2FA_ENABLED` (`INFO`). |
| `POST /api/auth/step-up` | TV1/TV2 | Bearer JWT + `{otp_code}` | Xác minh OTP $\rightarrow$ cập nhật `session.step_up_verified_at = now()`, ghi log `STEP_UP_SUCCESS` (`INFO`). (Nếu user chưa bật 2FA thì trả lỗi yêu cầu bật 2FA trước khi mở tài liệu Mật). |
| `POST /api/auth/refresh` | TV2 | Cookie `refresh_token` | **Xoay vòng Refresh Token:** Tra cứu `SHA-256(cookie)`. Nếu `is_revoked=True` $\rightarrow$ **REUSE DETECTED**: hủy toàn bộ `sessions` và `refresh_tokens` của `user_id`, xóa cookie, ghi log `TOKEN_REUSE_DETECTED` (`CRITICAL`), trả `401`. Nếu hợp lệ $\rightarrow$ đánh dấu token cũ `is_revoked=True`, cấp token mới cùng `token_family_id`, trả Access JWT mới + set cookie mới. |
| `POST /api/auth/logout` | TV2 | Bearer JWT + Cookie | Thu hồi session hiện tại + refresh token tương ứng, xóa cookie, ghi log `LOGOUT`. |
| `GET /api/sessions` | TV2 | Bearer JWT | Trả danh sách các phiên đang hoạt động của chính user (nếu `ADMIN` có thể truyền `?all=true`). |
| `DELETE /api/sessions/{sid}` | TV2 | Bearer JWT | Thu hồi phiên `sid` (chỉ chính chủ hoặc `ADMIN`), vô hiệu hóa mọi refresh token của phiên đó, ghi log `SESSION_REVOKED` (`WARN`). |
| `GET /api/documents` | TV3 | Bearer JWT | Trả danh mục metadata (`id, title, classification, department`) để hiển thị danh sách (chưa trả `content`). |
| `GET /api/documents/{id}` | TV3 | Bearer JWT (+ Header `X-Demo-IP` tùy chọn) | Gọi kiểm tra **RBAC+ABAC** từ TV2: `PUBLIC` ai cũng xem; `INTERNAL` cùng `department` hoặc `ADMIN`; `CONFIDENTIAL` chỉ `MANAGER` cùng `department` hoặc `ADMIN` (sai quyền $\rightarrow$ ghi log `IDOR_OR_FORBIDDEN` mức `CRITICAL` và trả `403 FORBIDDEN`). Nếu là `CONFIDENTIAL` **hoặc** `User-Agent` / `X-Demo-IP` khác lúc tạo phiên $\rightarrow$ gọi `require_step_up()`: kiểm tra `now - step_up_verified_at <= 180s`, nếu không thỏa $\rightarrow$ trả `403 STEP_UP_REQUIRED`. |
| `GET /api/audit-logs` | TV3 | Bearer JWT (`ADMIN` only) | Trả danh sách log mới nhất, hỗ trợ lọc `?severity=CRITICAL&action=...` để FE tô đỏ cảnh báo. |

### Chữ ký hàm dùng chung bắt buộc (Stubs khóa từ Ngày 1)

* Trong `backend/app/services/audit.py` (TV1 tạo khung, TV3 viết ruột):
`write_audit_log(db: Session, action: str, status: str, severity: str, ip_address: str, user_agent: str, user_id: int | None = None, username: str | None = None, target: str | None = None, detail: str | None = None) -> None`
* Trong `backend/app/dependencies.py` (TV1 tạo khung, TV2 viết ruột):
`get_current_session_user(request: Request, db: Session) -> tuple[User, UserSession]` (xác minh JWT **và** kiểm tra `session.is_active == True` trong DB để khi thu hồi phiên hoặc Token Reuse thì Access Token cũng lập tức mất hiệu lực!).
`check_doc_access(user: User, doc: Document) -> bool`
`require_step_up(session: UserSession, request: Request) -> None` (ném `HTTPException(403, {"error_code": "STEP_UP_REQUIRED", ...})` nếu chưa thỏa).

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
* **Demo đổi ngữ cảnh trên `localhost`:** Vì chạy cục bộ IP luôn là `127.0.0.1`, Backend lấy IP theo thứ tự ưu tiên `request.headers.get("X-Demo-IP") or request.client.host`. Nhờ vậy lúc demo chỉ cần mở trình duyệt khác (đổi User-Agent) hoặc gửi header `X-Demo-IP` là kích hoạt ngay Step-up Auth.
* **Khóa tính năng (Feature Freeze) tối Ngày 5:** Ngày 6 chỉ sửa lỗi biên, đóng gói script reset DB sạch (`python seed.py --reset`), quay video dự phòng 1080p và lắp ráp Slide từ ảnh chụp thật của từng thành viên; Ngày 7 tổng duyệt đúng 15 phút (3 phút kiến trúc – 9 phút demo 5 bước – 3 phút đánh giá thực tế & hướng phát triển).
* **4 điểm nêu thẳng trong phần Hạn chế & Hướng phát triển (khi bảo vệ):** (1) Chưa có mã khôi phục 2FA (*Recovery Codes*) khi mất điện thoại; (2) Khóa `totp_secret` trong DB bản production cần mã hóa AES-256-GCM với KMS riêng; (3) Cần cửa sổ ân hạn (*grace window*) ở server nếu người dùng mở nhiều tab trình duyệt đồng thời; (4) Triển khai thật cần HTTPS chuẩn (`COOKIE_SECURE=true`) sau Reverse Proxy tin cậy.

---

## 8. Tiêu chí nghiệm thu: 5 Kịch bản Demo bắt buộc phải xanh

1. **Đăng nhập & 2FA:** Tài khoản `truongphong` đăng nhập $\rightarrow$ vào trang 2FA quét mã QR bằng điện thoại $\rightarrow$ xác minh OTP $\rightarrow$ đăng xuất và đăng nhập lại (thử nhập sai mật khẩu 5 lần để kích hoạt khóa `429 ACCOUNT_LOCKED`, sau đó đăng nhập đúng kèm mã OTP 6 số).
2. **Step-up Authentication:** Dùng `truongphong` mở `doc_2` (*Nội bộ / SALES*) $\rightarrow$ mở ngay lập tức; bấm mở `doc_3` (*Mật / SALES*) $\rightarrow$ nhận `403 STEP_UP_REQUIRED`, bật popup yêu cầu nhập lại OTP điện thoại $\rightarrow$ nhập đúng mới hiện nội dung.
3. **Mô phỏng đánh cắp phiên (Token Theft):** TV6 sao chép cookie `refresh_token` cũ của `truongphong`. Sau khi trình duyệt đã xoay vòng sang token mới, TV6 dùng Postman gửi lại `refresh_token` cũ vào `/api/auth/refresh` $\rightarrow$ hệ thống trả `401 TOKEN_REUSE_DETECTED`, hủy toàn bộ phiên khiến trình duyệt người dùng thật bị đá văng ngay lập tức, đồng thời sinh bản ghi `CRITICAL` trong Audit Log.
4. **Mô phỏng leo thang đặc quyền (IDOR):** TV6 dùng Access Token của `nhanvien` gọi thẳng `GET /api/documents/4` (tài liệu `CONFIDENTIAL` của `IT_SEC`) $\rightarrow$ hệ thống chặn với `403 FORBIDDEN` và ghi log cảnh báo `CRITICAL`.
5. **Truy vết & Thu hồi phiên:** Đăng nhập `admin`, mở trang Audit Log hiển thị đầy đủ vết thời gian thực của 4 bước trên (tô đỏ các dòng `CRITICAL` kèm IP, User-Agent, thời điểm) và bấm thu hồi từ xa một phiên đang hoạt động.

