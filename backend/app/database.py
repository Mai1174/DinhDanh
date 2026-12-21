"""Thiết lập SQLAlchemy 2.0 engine và SessionLocal cho SQLite.

Thuộc sở hữu: TV1 (Tech Lead).
"""

import os
from collections.abc import Generator

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import BASE_DIR, settings


def _ensure_sqlite_dir(database_url: str) -> None:
    """Tự động tạo thư mục backend/data và thư mục chứa file SQLite trước khi kết nối."""
    (BASE_DIR / "data").mkdir(parents=True, exist_ok=True)
    prefix = "sqlite:///"
    if not database_url.startswith(prefix):
        return
    db_path_str = database_url[len(prefix):]
    if db_path_str and db_path_str != ":memory:":
        db_dir = os.path.dirname(db_path_str)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)


_ensure_sqlite_dir(settings.DATABASE_URL)

_is_sqlite = settings.DATABASE_URL.startswith("sqlite")
_connect_args = {"check_same_thread": False} if _is_sqlite else {}

engine: Engine = create_engine(
    settings.DATABASE_URL,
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
