"""Tạo dữ liệu mẫu: 3 tài khoản và 4 tài liệu (PROJECT_SPEC.md Mục 4).

Thuộc sở hữu: TV3 (nhánh feat/tv3-docs-audit).

    python seed.py            # bổ sung dữ liệu còn thiếu, giữ nguyên dữ liệu đang có
    python seed.py --reset    # xóa sạch cả 6 bảng rồi tạo lại dữ liệu gốc
"""

import argparse
import sys

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models  # noqa: F401 - đăng ký đủ 6 bảng vào Base.metadata
from app.database import Base, SessionLocal, engine
from app.models import Document, User
from app.services.auth_service import hash_password

DEMO_PASSWORD = "Pass@1234"

USERS = [
    {"username": "nhanvien", "role": "STAFF", "department": "SALES"},
    {"username": "truongphong", "role": "MANAGER", "department": "SALES"},
    {"username": "admin", "role": "ADMIN", "department": "IT_SEC"},
]

# id cố định vì kịch bản demo và bộ test của TV6 gọi thẳng /api/documents/1..4
DOCUMENTS = [
    {
        "id": 1,
        "title": "Nội quy an toàn thông tin chung",
        "classification": "PUBLIC",
        "department": "ALL",
        "content": (
            "1. Khóa màn hình khi rời khỏi bàn làm việc.\n"
            "2. Không chia sẻ mật khẩu hoặc mã OTP cho bất kỳ ai, kể cả bộ phận kỹ thuật.\n"
            "3. Bật xác thực 2 lớp cho tài khoản nội bộ.\n"
            "4. Báo ngay cho phòng IT_SEC khi thấy phiên đăng nhập lạ hoặc email đáng ngờ."
        ),
    },
    {
        "id": 2,
        "title": "Báo cáo kinh doanh Quý 4",
        "classification": "INTERNAL",
        "department": "SALES",
        "content": (
            "Phạm vi: phòng SALES (số liệu minh họa).\n"
            "Doanh thu quý đạt 12,4 tỷ đồng, bằng 103% kế hoạch.\n"
            "Có 18 khách hàng mới, tập trung ở khối bán lẻ.\n"
            "Việc cần làm: rút ngắn thời gian phản hồi báo giá trong quý tới."
        ),
    },
    {
        "id": 3,
        "title": "Hợp đồng đối tác chiến lược",
        "classification": "CONFIDENTIAL",
        "department": "SALES",
        "content": (
            "Tài liệu Mật: chỉ trưởng phòng SALES và quản trị viên được xem "
            "(nội dung minh họa).\n"
            "Thời hạn hợp tác: 24 tháng.\n"
            "Mức chiết khấu áp dụng cho đối tác: 18%.\n"
            "Hai bên không tiết lộ điều khoản giá cho bên thứ ba."
        ),
    },
    {
        "id": 4,
        "title": "Tài liệu cấu hình mật mã hệ thống",
        "classification": "CONFIDENTIAL",
        "department": "IT_SEC",
        "content": (
            "Tài liệu Mật: chỉ quản trị viên được xem (nội dung minh họa, không chứa khóa thật).\n"
            "Băm mật khẩu: Argon2id.\n"
            "Access token: JWT HS256, hạn 5 phút.\n"
            "Refresh token: xoay vòng mỗi lần dùng, trong DB chỉ lưu bản băm SHA-256."
        ),
    },
]


def seed(db: Session) -> tuple[int, int]:
    """Thêm các bản ghi còn thiếu, trả về (số tài khoản, số tài liệu) vừa tạo."""
    existing_users = set(db.scalars(select(User.username)))
    existing_docs = set(db.scalars(select(Document.id)))

    new_users = [
        User(**data, password_hash=hash_password(DEMO_PASSWORD))
        for data in USERS
        if data["username"] not in existing_users
    ]
    new_docs = [Document(**data) for data in DOCUMENTS if data["id"] not in existing_docs]

    db.add_all(new_users + new_docs)
    db.commit()
    return len(new_users), len(new_docs)


def main() -> None:
    parser = argparse.ArgumentParser(description="Tạo dữ liệu mẫu cho Mini-IAM Portal")
    parser.add_argument(
        "--reset", action="store_true", help="xóa sạch cả 6 bảng trước khi tạo lại"
    )
    args = parser.parse_args()

    # Windows dùng bảng mã cũ khi chuyển output ra file, in tiếng Việt sẽ lỗi
    sys.stdout.reconfigure(encoding="utf-8")

    if args.reset:
        Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)

    with SessionLocal() as db:
        users, docs = seed(db)

    print(f"{'Đã reset DB. ' if args.reset else ''}Tạo mới {users} tài khoản, {docs} tài liệu.")
    print(f"DB: {engine.url.database}")


if __name__ == "__main__":
    main()
