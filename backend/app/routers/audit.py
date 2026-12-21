"""Router nhật ký bảo mật (/api/audit-logs).

Thuộc sở hữu: TV3 (nhánh feat/tv3-docs-audit).
Endpoints theo Mục 5:
- GET /api/audit-logs
"""

from fastapi import APIRouter

router = APIRouter(prefix="/api/audit-logs", tags=["audit"])
