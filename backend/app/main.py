"""Entrypoint FastAPI cho Mini-IAM & Secure Document Portal.

Thuộc sở hữu: TV1 (Tech Lead).
"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import models  # noqa: F401 - Đảm bảo models được đăng ký với Base.metadata
from app.config import settings
from app.database import Base, engine
from app.routers import audit, auth, documents, sessions
from app.schemas import ErrorCode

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


_DEFAULT_ERROR_CODE_BY_STATUS: dict[int, str] = {
    status.HTTP_401_UNAUTHORIZED: ErrorCode.INVALID_CREDENTIALS.value,
    status.HTTP_403_FORBIDDEN: ErrorCode.FORBIDDEN.value,
    status.HTTP_429_TOO_MANY_REQUESTS: ErrorCode.ACCOUNT_LOCKED.value,
}


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(
    _request: Request, exc: StarletteHTTPException
) -> JSONResponse:
    """Chuẩn hóa mọi HTTPException về dạng {"error_code": ..., "message": ...} (Mục 5)."""
    if (
        isinstance(exc.detail, dict)
        and "error_code" in exc.detail
        and "message" in exc.detail
    ):
        payload = {
            "error_code": exc.detail["error_code"],
            "message": exc.detail["message"],
        }
    else:
        error_code = _DEFAULT_ERROR_CODE_BY_STATUS.get(
            exc.status_code, f"HTTP_{exc.status_code}"
        )
        payload = {
            "error_code": error_code,
            "message": str(exc.detail),
        }
    return JSONResponse(status_code=exc.status_code, content=payload)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    _request: Request, _exc: RequestValidationError
) -> JSONResponse:
    """Chuẩn hóa lỗi validation 422 về định dạng lỗi thống nhất (Mục 5)."""
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content={
            "error_code": f"HTTP_{status.HTTP_422_UNPROCESSABLE_CONTENT}",
            "message": "Dữ liệu đầu vào không hợp lệ",
        },
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(
    _request: Request, exc: Exception
) -> JSONResponse:
    """Bắt lỗi không mong muốn (500) theo định dạng lỗi thống nhất."""
    logger.exception("Unhandled server error: %s", exc)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error_code": f"HTTP_{status.HTTP_500_INTERNAL_SERVER_ERROR}",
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
