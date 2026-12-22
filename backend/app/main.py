"""Entrypoint FastAPI cho Mini-IAM & Secure Document Portal.

Thuộc sở hữu: TV1 (Tech Lead).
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
