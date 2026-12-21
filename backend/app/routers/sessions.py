"""Router quản lý phiên đăng nhập (/api/sessions).

Thuộc sở hữu: TV2 (nhánh feat/tv2-session-authz).
Endpoints theo Mục 5:
- GET    /api/sessions
- DELETE /api/sessions/{sid}
"""

from fastapi import APIRouter

router = APIRouter(prefix="/api/sessions", tags=["sessions"])
