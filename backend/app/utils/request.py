"""Các hàm tiện ích trích xuất ngữ cảnh từ FastAPI Request (dùng chung TV1–TV3).

Thuộc sở hữu: TV1 (Tech Lead).
"""

from fastapi import Request


def get_client_ip(request: Request) -> str:
    """Lấy IP theo thứ tự ưu tiên X-Demo-IP -> request.client.host -> 'unknown'."""
    demo_ip = request.headers.get("X-Demo-IP")
    if demo_ip and demo_ip.strip():
        return demo_ip.strip()
    return request.client.host if request.client else "unknown"


def get_user_agent(request: Request) -> str:
    """Lấy chuỗi User-Agent từ request header."""
    return request.headers.get("user-agent", "")
