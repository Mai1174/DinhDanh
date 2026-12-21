"""Router xác thực & 2FA (/api/auth).

Thuộc sở hữu: TV1 (nhánh feat/tv1-auth).
Endpoints theo Mục 5:
- POST /api/auth/register
- POST /api/auth/login
- POST /api/auth/2fa/setup
- POST /api/auth/2fa/verify
- POST /api/auth/step-up
(POST /api/auth/refresh & POST /api/auth/logout: TV2 triển khai)
"""

from fastapi import APIRouter

router = APIRouter(prefix="/api/auth", tags=["auth"])
