#!/usr/bin/env python3
"""Bật/tắt cấu hình bảo vệ nhánh trên GitHub cho repo DinhDanh.

Thuộc sở hữu: TV1 (hạ tầng). Chạy thủ công, cần quyền admin repo.

VÌ SAO CẦN SCRIPT NÀY
----------------------
Cấu hình bảo vệ nhánh trên GitHub nằm trong setting của repo, KHÔNG nằm trong
git. Nghĩa là nó không được version hóa, không review được, và rất dễ bị bật
tắt nhầm. Script này biến cấu hình đó thành mã nguồn để:

  * Cả nhóm nhìn thấy chính xác nhánh nào được bảo vệ, mức nào.
  * Chạy lại được trên repo mới / sau khi bị reset.
  * Phát hiện khi ai đó tắt bảo vệ (`--check`).

LUẬT DỰ ÁN (PROJECT_SPEC.md Mục 6)
-----------------------------------
  * Mọi PR nhắm vào `dev`.
  * `main` CHỈ nhận PR đi ra từ `dev`.
  * `enforce_admins` PHẢI bật — nếu không, admin (chính TV1) vẫn push thẳng
    được vào `main`, đúng lỗ hổng đã xảy ra ở commit 110254c.

CÁCH DÙNG
---------
    export GITHUB_TOKEN=ghp_...        # cần scope repo (admin)
    python scripts/setup_branch_protection.py --check     # chỉ đọc, không sửa
    python scripts/setup_branch_protection.py --apply     # ghi cấu hình
    python scripts/setup_branch_protection.py --apply --dry-run

Token lấy ở https://github.com/settings/tokens (classic, scope `repo`).
Script KHÔNG đọc token từ file trong repo để tránh commit nhầm bí mật.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

REPO = os.getenv("GITHUB_REPOSITORY", "Mai1174/DinhDanh")
API = "https://api.github.com"
TOKEN_ENV = "GITHUB_TOKEN"

# Tên job trong .github/workflows/pr-source-guard.yml — phải khớp chính xác
# thì required status check mới nhận đúng.
PR_GUARD_CHECK = "pr-source-guard"


def _request(method: str, path: str, token: str, payload: dict | None = None):
    """Gọi GitHub REST API, trả (status_code, body_text)."""
    url = f"{API}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def desired_protection() -> dict:
    """Cấu hình bảo vệ mong muốn cho một nhánh.

    Dùng chung cho `main` (chặt nhất) và `dev` (chặt tương đương, trừ required
    status check vì check chỉ chạy trên PR vào main).
    """
    return {
        "required_status_checks": None,
        "enforce_admins": True,          # <-- chốt lỗ hổng: admin cũng không push thẳng
        "required_pull_request_reviews": {
            "dismiss_stale_reviews": True,
            "require_code_owner_reviews": True,
            "required_approving_review_count": 1,
            "require_last_push_approval": False,
        },
        "restrictions": None,
        "required_linear_history": False,
        "allow_force_pushes": False,
        "allow_deletions": False,
        "block_creations": False,
        "required_conversation_resolution": True,
        "lock_branch": False,
        "allow_fork_syncing": False,
    }


def main_protection() -> dict:
    """Bảo vệ `main`: giống dev nhưng BẮT BUỘC status check pr-source-guard.

    Required status check là thứ thực thi luật "chỉ dev được PR vào main".
    Không có nó, một PR từ feat/tv2-... vào main vẫn merge được.
    """
    cfg = desired_protection()
    cfg["required_status_checks"] = {
        "strict": True,
        "contexts": [PR_GUARD_CHECK],
    }
    return cfg


def check_branch(branch: str, token: str) -> tuple[bool, list[str]]:
    """Đọc cấu hình hiện tại và so với mong muốn. Trả (đạt?, danh sách lệch)."""
    status, body = _request("GET", f"/repos/{REPO}/branches/{branch}/protection", token)
    want = main_protection() if branch == "main" else desired_protection()

    if status == 404:
        return False, ["chưa bật branch protection"]

    if status != 200:
        return False, [f"không đọc được cấu hình (HTTP {status})"]

    cur = json.loads(body)
    problems: list[str] = []

    if not cur.get("enforce_admins", {}).get("enabled", False):
        problems.append("enforce_admins đang TẮT (admin push thẳng được vào nhánh)")

    pr = cur.get("required_pull_request_reviews") or {}
    if pr.get("required_approving_review_count", 0) < 1:
        problems.append("chưa bắt buộc ít nhất 1 approval")
    if not pr.get("require_code_owner_reviews", False):
        problems.append("chưa bắt buộc review từ Code Owners")
    if not pr.get("dismiss_stale_reviews", False):
        problems.append("chưa bật dismiss_stale_reviews")

    if cur.get("allow_force_pushes", {}).get("enabled", False):
        problems.append("đang cho phép force push")
    if cur.get("allow_deletions", {}).get("enabled", False):
        problems.append("đang cho phép xóa nhánh")

    if branch == "main":
        rsc = cur.get("required_status_checks")
        contexts = (rsc or {}).get("contexts") or []
        if PR_GUARD_CHECK not in contexts:
            problems.append(
                f"thiếu required status check '{PR_GUARD_CHECK}' "
                "(luật 'chỉ dev được PR vào main' chưa được thực thi)"
            )

    return (not problems), problems


def apply_branch(branch: str, token: str, dry_run: bool) -> bool:
    """Ghi cấu hình bảo vệ cho một nhánh."""
    cfg = main_protection() if branch == "main" else desired_protection()
    if dry_run:
        print(f"  [dry-run] PUT /repos/{REPO}/branches/{branch}/protection")
        print(json.dumps(cfg, indent=2, ensure_ascii=False))
        return True

    status, body = _request(
        "PUT", f"/repos/{REPO}/branches/{branch}/protection", token, cfg
    )
    if status in (200, 201):
        print(f"  OK: đã ghi cấu hình cho '{branch}' (HTTP {status})")
        return True

    print(f"  LỖI: HTTP {status} khi ghi '{branch}'")
    print(body[:800])
    return False


def main() -> int:
    ap = argparse.ArgumentParser(description="Bật/tắt bảo vệ nhánh GitHub cho DinhDanh")
    ap.add_argument("--apply", action="store_true", help="ghi cấu hình (mặc định chỉ kiểm tra)")
    ap.add_argument("--check", action="store_true", help="chỉ kiểm tra (mặc định)")
    ap.add_argument("--dry-run", action="store_true", help="in cấu hình sẽ ghi, không gọi API ghi")
    ap.add_argument("--branch", action="append", help="nhánh cần xử lý (mặc định: dev, main)")
    args = ap.parse_args()

    token = os.getenv(TOKEN_ENV, "").strip()
    if not token:
        print(
            f"Thiếu biến môi trường {TOKEN_ENV}.\n"
            "  PowerShell: $env:GITHUB_TOKEN = 'ghp_...'\n"
            "  bash:       export GITHUB_TOKEN=ghp_...",
            file=sys.stderr,
        )
        return 2

    branches = args.branch or ["dev", "main"]
    mode_apply = args.apply and not args.check
    failed = False

    for branch in branches:
        print(f"\n=== {branch} ===")
        if mode_apply:
            if not apply_branch(branch, token, args.dry_run):
                failed = True
        else:
            ok, problems = check_branch(branch, token)
            if ok:
                print("  ĐẠT: cấu hình khớp mong muốn")
            else:
                failed = True
                print("  LỆCH:")
                for p in problems:
                    print(f"    - {p}")

    if not mode_apply:
        print(
            "\nChạy lại với --apply để ghi cấu hình đúng."
            if failed
            else "\nMọi thứ đã đúng."
        )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
