"""Cấu hình ứng dụng đọc từ biến môi trường (.env).

Thuộc sở hữu: TV1 (Tech Lead).
"""

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

# Thư mục backend/ làm chuẩn tuyệt đối để chạy ở repo root hay backend/ đều nhất quán.
BASE_DIR = Path(__file__).resolve().parent.parent
_ROOT_ENV = BASE_DIR.parent / ".env"

if _ROOT_ENV.exists():
    load_dotenv(_ROOT_ENV)
else:
    load_dotenv()


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _normalize_database_url(raw_url: str) -> str:
    """Chuẩn hóa đường dẫn SQLite tương đối về BASE_DIR/data/app.db (tránh sinh 2 file DB)."""
    prefix = "sqlite:///./"
    if raw_url.startswith(prefix):
        rel_path = raw_url[len(prefix):]
        return f"sqlite:///{(BASE_DIR / rel_path).resolve().as_posix()}"
    return raw_url


@dataclass(frozen=True)
class Settings:
    """Biến môi trường khóa cứng theo Mục 3 của PROJECT_SPEC.md."""

    DATABASE_URL: str = _normalize_database_url(
        os.getenv("DATABASE_URL", "sqlite:///./data/app.db")
    )
    JWT_SECRET: str = os.getenv("JWT_SECRET", "super-secret-change-in-demo-2026")
    JWT_ALGORITHM: str = os.getenv("JWT_ALGORITHM", "HS256")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "5"))
    REFRESH_TOKEN_EXPIRE_DAYS: int = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7"))
    STEP_UP_TTL_SECONDS: int = int(os.getenv("STEP_UP_TTL_SECONDS", "180"))
    COOKIE_SECURE: bool = _parse_bool(os.getenv("COOKIE_SECURE"), default=False)
    MAX_FAILED_LOGIN_ATTEMPTS: int = int(os.getenv("MAX_FAILED_LOGIN_ATTEMPTS", "5"))
    LOCKOUT_MINUTES: int = int(os.getenv("LOCKOUT_MINUTES", "5"))

    # Không dùng allow_origins=["*"] kèm allow_credentials=True (Mục 7).
    # Frontend dùng Vite proxy /api -> http://localhost:8000 (same-origin).
    CORS_ORIGINS: tuple[str, ...] = field(
        default_factory=lambda: (
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        )
    )


settings = Settings()
