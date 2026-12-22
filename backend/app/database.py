"""Thiết lập SQLAlchemy 2.0 engine và SessionLocal cho SQLite.

Thuộc sở hữu: TV1 (Tech Lead).
"""

from collections.abc import Generator
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import settings

BACKEND_DIR = Path(__file__).resolve().parents[1]


def _resolve_database_url(database_url: str) -> str:
    """Neo mọi đường dẫn SQLite tương đối vào thư mục backend/ và tự tạo thư mục cha."""
    prefix = "sqlite:///"
    if not database_url.startswith(prefix):
        return database_url

    db_path_str = database_url[len(prefix):]
    if not db_path_str or db_path_str == ":memory:":
        return database_url

    raw_path = Path(db_path_str)
    resolved_path = raw_path if raw_path.is_absolute() else (BACKEND_DIR / raw_path).resolve()
    resolved_path.parent.mkdir(parents=True, exist_ok=True)
    return f"{prefix}{resolved_path.as_posix()}"


DATABASE_URL = _resolve_database_url(settings.DATABASE_URL)

_is_sqlite = DATABASE_URL.startswith("sqlite")
_connect_args = {"check_same_thread": False} if _is_sqlite else {}

engine: Engine = create_engine(
    DATABASE_URL,
    connect_args=_connect_args,
    future=True,
)


if _is_sqlite:
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
        """Bật kiểm tra khóa ngoại (FOREIGN KEY) trên SQLite."""
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
    class_=Session,
)


class Base(DeclarativeBase):
    """Base class cho toàn bộ ORM models (SQLAlchemy 2.0)."""


def get_db() -> Generator[Session, None, None]:
    """Dependency cung cấp DB session cho mỗi request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
