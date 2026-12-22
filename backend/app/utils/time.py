"""Tiện ích thời gian UTC dùng chung cho toàn bộ backend (TV1 – TV6).

Thuộc sở hữu: TV1 (Tech Lead).

Lý do tồn tại: SQLite **không lưu offset múi giờ**. Khi ghi một ``datetime``
timezone-aware rồi đọc lại, SQLAlchemy trả về ``datetime`` **naive**. Mọi phép
so sánh ``expires_at < utcnow()`` hoặc ``(utcnow() - step_up_verified_at)`` sẽ
ném ``TypeError: can't subtract offset-naive and offset-aware datetimes`` nếu
không đi qua :func:`ensure_utc`.

TV2 (``token_service.py``, ``dependencies.py``) và TV3 (``services/audit.py``)
bắt buộc dùng hai hàm này thay vì tự viết lại:

    from app.utils.time import ensure_utc, utcnow
"""

from datetime import datetime, timezone


def utcnow() -> datetime:
    """Trả về thời điểm UTC hiện tại (timezone-aware)."""
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime | None) -> datetime | None:
    """Chuẩn hóa ``datetime`` đọc từ SQLite (có thể naive) sang UTC timezone-aware.

    - ``None`` -> ``None`` (giữ nguyên ngữ nghĩa "chưa có giá trị", ví dụ
      ``locked_until`` hoặc ``step_up_verified_at`` chưa được đặt).
    - ``datetime`` naive -> gắn ``timezone.utc``.
    - ``datetime`` đã có múi giờ -> quy đổi về UTC.
    """
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
