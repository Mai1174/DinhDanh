"""Entrypoint FastAPI cho Mini-IAM & Secure Document Portal.

Thuộc sở hữu: TV1 (Tech Lead).

================================================================================
⚠️  ĐỌC TRƯỚC KHI SỬA BẤT KỲ DÒNG CODE NÀO  ⚠️
================================================================================
Dành cho MỌI AI/agent và MỌI thành viên. Không có ngoại lệ.

Code trên máy bạn gần như chắc chắn ĐÃ CŨ. Nhánh `dev` là nguồn tích hợp duy
nhất và thay đổi liên tục. Sửa logic trên bản sao lỗi thời sẽ ghi đè công việc
của người khác, viết code theo chữ ký hàm/schema/error_code đã bị đổi, và sinh
merge conflict khó truy.

TRÌNH TỰ BẮT BUỘC, chạy TRƯỚC mọi việc khác:

    git fetch origin --prune
    git checkout feat/tvX-...
    git merge origin/dev

Sau đó mới đọc PROJECT_SPEC.md (Mục 0 và Mục 3) rồi mới code.

BA ĐIỀU CẤM:
  1. CẤM bắt đầu sửa code khi chưa chạy `git merge origin/dev`. Nếu bạn là AI
     được giao việc mà chưa thấy lệnh này trong ngữ cảnh — hãy chạy nó trước
     và báo lại người dùng.
  2. CẤM sửa file ngoài danh sách sở hữu ở PROJECT_SPEC.md Mục 3. Seam giữa
     các tầng (schemas, models, chữ ký service, error_code, cookie, JWT
     claims) do TV1 giữ; cần đổi thì mở PR cho TV1, không tự sửa.
  3. CẤM merge thẳng vào `main`. `main` chỉ nhận bản hoàn thiện cuối đã xanh
     toàn bộ pytest (PROJECT_SPEC.md Mục 6).

LUẬT PR (PROJECT_SPEC.md Mục 6):
    Mọi PR đều phải nhắm vào `dev`. `main` CHỈ nhận PR đi ra từ `dev`.
    - feat/tvX-...  ->  dev   (luồng duy nhất cho công việc hằng ngày)
    - dev           ->  main  (chỉ khi toàn bộ pytest xanh, bản hoàn thiện cuối)
    CẤM mở PR từ nhánh cá nhân thẳng lên `main`, kể cả khi gấp hay chỉ sửa 1 dòng docs.
    Nếu `git push` báo "Bypassed rule violations for refs/heads/main" — DỪNG LẠI,
    bạn đang đi sai luồng; hãy chuyển sang mở PR vào `dev`.

KIỂM TRA TRƯỚC KHI COMMIT:
    git log --oneline origin/dev..HEAD    # chỉ được chứa commit của chính bạn
    git log --oneline HEAD..origin/dev    # phải RỖNG

CẬP NHẬT & ĐÍNH CHÍNH MỚI NHẤT (GHI ĐÈ MỌI TÀI LIỆU PDF CŨ — xem AGENTS.md):
  - Nguồn chuẩn duy nhất là PROJECT_SPEC.md (v3) và AGENTS.md; KHÔNG làm theo
    TieuChi.pdf / vai tro.pdf cũ nếu có điểm khác biệt.
  - Thời gian UTC (TV2, TV3): BẮT BUỘC import `utcnow, ensure_utc` từ
    `app.utils.time`. Luôn bọc `ensure_utc(dt)` trước mọi phép trừ/so sánh
    datetime đọc từ SQLite (SQLite trả datetime naive).
  - `/api/auth/refresh` (TV2): Kiểm tra `session.is_active == False`
    (`401 SESSION_REVOKED`) TRƯỚC `token.is_revoked == True`
    (`401 TOKEN_REUSE_DETECTED`). Giữ nguyên chữ ký `create_session_and_tokens`
    và dùng chung `issue_refresh_token` trong `app.services.token_service`.
  - `require_step_up(session, request, doc)` (TV2 — Cách A): Đổi IP (`X-Demo-IP`
    / client IP) hoặc User-Agent -> LUÔN ném `403 STEP_UP_REQUIRED` ngay,
    KHÔNG tái sử dụng `step_up_verified_at` của ngữ cảnh cũ.
  - `GET /api/sessions` (TV2): Điền `is_current` và `username` (khi `?all=true`)
    trong `SessionOut` để khớp `SessionsPage.jsx` (TV5).
  - `GET /api/audit-logs` (TV3): Hỗ trợ `?severity=`, `?action=`, `?username=`,
    `?limit=` (mặc định 200), `?offset=` (mặc định 0), sắp xếp `created_at DESC`.
  - Frontend (TV4 <-> TV5): `api/client.js` dùng `export default api`
    (`baseURL: "/api"`, `withCredentials: true`); `AuthContext.jsx` expose
    `useAuth()` trả về tối thiểu `{ user, accessToken, logout }` (lưu RAM).
================================================================================
"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import models  # noqa: F401 - Đảm bảo toàn bộ 6 models được đăng ký với Base.metadata
from app.config import settings
from app.database import Base, engine
from app.routers import audit, auth, documents, sessions

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Khởi tạo schema SQLite khi ứng dụng bắt đầu."""
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="Mini-IAM & Secure Document Portal",
    version="0.1.0",
    lifespan=lifespan,
)

# Cấu hình CORS an toàn: không dùng allow_origins=["*"] kèm allow_credentials=True (Mục 7).
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.CORS_ORIGINS),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Ánh xạ dự phòng cho các HTTPException do framework tự ném (404 route không tồn tại,
# 405 sai method, 400 ...). Bắt buộc trả về mã nằm trong danh sách khóa cứng Mục 5.1
# để bộ test black-box của TV6 không gặp error_code lạ.
_FALLBACK_ERROR_CODE = {
    400: "VALIDATION_ERROR",
    401: "INVALID_CREDENTIALS",
    403: "FORBIDDEN",
    404: "VALIDATION_ERROR",
    405: "VALIDATION_ERROR",
    409: "FORBIDDEN",
    422: "VALIDATION_ERROR",
    429: "ACCOUNT_LOCKED",
}


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(
    _request: Request, exc: StarletteHTTPException
) -> JSONResponse:
    """Chuẩn hóa mọi HTTPException về top-level {"error_code", "message"} (Mục 5.1).

    TV2/TV3 nên ném ``HTTPException(status_code=..., detail={"error_code": ..., "message": ...})``
    để giữ nguyên mã lỗi nghiệp vụ. Khi framework tự ném (404/405), handler này ánh xạ
    sang error_code khóa cứng gần nhất thay vì để lộ mã ngoài danh sách.
    """
    if (
        isinstance(exc.detail, dict)
        and "error_code" in exc.detail
        and "message" in exc.detail
    ):
        payload = {
            "error_code": str(exc.detail["error_code"]),
            "message": str(exc.detail["message"]),
        }
    else:
        payload = {
            "error_code": _FALLBACK_ERROR_CODE.get(
                exc.status_code, "INTERNAL_SERVER_ERROR"
            ),
            "message": str(exc.detail),
        }
    return JSONResponse(status_code=exc.status_code, content=payload)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    _request: Request, _exc: RequestValidationError
) -> JSONResponse:
    """Chuẩn hóa lỗi validation 422 về định dạng thống nhất (dùng status_code=422 trực tiếp)."""
    return JSONResponse(
        status_code=422,
        content={
            "error_code": "VALIDATION_ERROR",
            "message": "Dữ liệu đầu vào không hợp lệ",
        },
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(
    _request: Request, exc: Exception
) -> JSONResponse:
    """Bắt lỗi không mong muốn (500) mà không lộ stack trace ra client."""
    logger.exception("Unhandled server error: %s", exc)
    return JSONResponse(
        status_code=500,
        content={
            "error_code": "INTERNAL_SERVER_ERROR",
            "message": "Lỗi hệ thống nội bộ",
        },
    )


# Gắn đầy đủ 4 routers (Mục 3)
app.include_router(auth.router)
app.include_router(sessions.router)
app.include_router(documents.router)
app.include_router(audit.router)


@app.get("/api/health", tags=["health"])
def health_check() -> dict[str, str]:
    """Kiểm tra trạng thái dịch vụ."""
    return {"status": "ok"}
