"""Router tài liệu nội bộ (/api/documents).

Thuộc sở hữu: TV3 (nhánh feat/tv3-docs-audit).
Endpoints theo Mục 5:
- GET /api/documents
- GET /api/documents/{id}
"""

from fastapi import APIRouter

router = APIRouter(prefix="/api/documents", tags=["documents"])
