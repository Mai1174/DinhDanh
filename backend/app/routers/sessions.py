"""Router quản lý phiên & vòng đời token (TV2 sở hữu).

Thuộc sở hữu: TV2 (nhánh feat/tv2-session-authz).
Dùng prefix="/api" để khai báo đủ 4 endpoint mà không sửa chéo auth.py hay main.py:
- POST   /api/auth/refresh
- POST   /api/auth/logout
- GET    /api/sessions
- DELETE /api/sessions/{sid}
"""

from fastapi import APIRouter

router = APIRouter(prefix="/api", tags=["sessions"])
