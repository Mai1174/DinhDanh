import { useCallback, useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import api from "../api/client";
import { useAuth } from "../context/AuthContext";

// Đọc payload của Access JWT đang giữ trong RAM. Theo spec, JWT chứa
// {sub, sid, role, department, iat, exp}. Chỉ dùng để biết "phiên hiện tại"
// và vai trò hiển thị, KHÔNG dùng để xác thực (server mới xác thực).
function decodeToken(token) {
  if (!token) return null;
  try {
    const part = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    const json = decodeURIComponent(
      atob(part)
        .split("")
        .map((c) => "%" + ("00" + c.charCodeAt(0).toString(16)).slice(-2))
        .join("")
    );
    return JSON.parse(json);
  } catch {
    return null;
  }
}

function errorMessage(err, fallback) {
  return err?.response?.data?.message || fallback;
}

// Server lưu giờ UTC; nếu chuỗi không có múi giờ thì coi là UTC rồi đổi sang giờ máy.
function formatTime(value) {
  if (!value) return "—";
  const s = /Z|[+-]\d{2}:?\d{2}$/.test(value) ? value : `${value}Z`;
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? value : d.toLocaleString("vi-VN");
}

function shortUA(ua) {
  if (!ua) return "—";
  return ua.length > 60 ? `${ua.slice(0, 60)}…` : ua;
}

export default function SessionsPage() {
  const { user, accessToken, logout } = useAuth();
  const navigate = useNavigate();
  const claims = useMemo(() => decodeToken(accessToken), [accessToken]);
  const isAdmin = (user?.role ?? claims?.role) === "ADMIN";

  const [showAll, setShowAll] = useState(false);
  const [sessions, setSessions] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [revokingId, setRevokingId] = useState(null);

  const currentSid = claims?.sid ?? null;

  const loadSessions = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const params = isAdmin && showAll ? { all: true } : undefined;
      const res = await api.get("/sessions", { params });
      const data = Array.isArray(res.data) ? res.data : res.data?.sessions ?? [];
      setSessions(data);
    } catch (err) {
      setError(errorMessage(err, "Không tải được danh sách phiên."));
    } finally {
      setLoading(false);
    }
  }, [isAdmin, showAll]);

  useEffect(() => {
    loadSessions();
  }, [loadSessions]);

  const handleRevoke = async (s) => {
    const isCurrent = s.is_current || s.id === currentSid;
    const ok = window.confirm(
      isCurrent
        ? "Đây là phiên hiện tại của bạn. Thu hồi sẽ đăng xuất ngay. Tiếp tục?"
        : `Thu hồi phiên ${s.id.slice(0, 8)}…?`
    );
    if (!ok) return;

    setRevokingId(s.id);
    setError("");
    setNotice("");
    try {
      await api.delete(`/sessions/${s.id}`);
      if (isCurrent) {
        // Phiên của chính mình đã bị hủy: xóa trạng thái trong RAM và về trang đăng nhập.
        // Nếu logout() của TV4 có gọi POST /auth/logout thì server trả 401 SESSION_REVOKED,
        // interceptor của client.js cũng xóa state và đẩy về /login, nên bỏ qua lỗi.
        try {
          if (typeof logout === "function") await logout();
        } catch {
          /* phiên đã bị thu hồi, bỏ qua */
        }
        navigate("/login", { replace: true, state: { message: "Bạn đã thu hồi phiên hiện tại." } });
        return;
      }
      setNotice("Đã thu hồi phiên.");
      await loadSessions();
    } catch (err) {
      setError(errorMessage(err, "Không thu hồi được phiên."));
    } finally {
      setRevokingId(null);
    }
  };

  return (
    <div style={{ padding: 24 }}>
      <h2>Quản lý phiên đăng nhập</h2>

      <div style={{ display: "flex", gap: 16, alignItems: "center", marginBottom: 12 }}>
        {isAdmin && (
          <label style={{ cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={showAll}
              onChange={(e) => setShowAll(e.target.checked)}
            />{" "}
            Xem phiên toàn hệ thống
          </label>
        )}
        <button onClick={loadSessions} disabled={loading}>
          {loading ? "Đang tải…" : "Làm mới"}
        </button>
      </div>

      {error && <div style={styles.error}>{error}</div>}
      {notice && <div style={styles.notice}>{notice}</div>}

      <table style={styles.table}>
        <thead>
          <tr>
            <th style={styles.th}>Mã phiên</th>
            {isAdmin && <th style={styles.th}>Tài khoản</th>}
            <th style={styles.th}>Địa chỉ IP</th>
            <th style={styles.th}>Trình duyệt / Thiết bị</th>
            <th style={styles.th}>Thời điểm tạo</th>
            <th style={styles.th}>Hoạt động gần nhất</th>
            <th style={styles.th}></th>
          </tr>
        </thead>
        <tbody>
          {!loading && sessions.length === 0 && (
            <tr>
              <td style={styles.td} colSpan={isAdmin ? 7 : 6}>
                Không có phiên nào đang hoạt động.
              </td>
            </tr>
          )}
          {sessions.map((s) => {
            const isCurrent = s.is_current || s.id === currentSid;
            return (
              <tr key={s.id} style={isCurrent ? styles.currentRow : undefined}>
                <td style={styles.td} title={s.id}>
                  <code>{s.id.slice(0, 8)}…</code>
                  {isCurrent && <span style={styles.badge}>Phiên hiện tại</span>}
                </td>
                {isAdmin && (
                  <td style={styles.td}>
                    {s.username ?? (s.user_id === user?.id ? user?.username : `#${s.user_id}`)}
                  </td>
                )}
                <td style={styles.td}>{s.ip_address || "—"}</td>
                <td style={styles.td} title={s.user_agent}>{shortUA(s.user_agent)}</td>
                <td style={styles.td}>{formatTime(s.created_at)}</td>
                <td style={styles.td}>{formatTime(s.last_seen_at)}</td>
                <td style={styles.td}>
                  <button
                    onClick={() => handleRevoke(s)}
                    disabled={revokingId === s.id}
                    style={styles.revokeBtn}
                  >
                    {revokingId === s.id ? "Đang thu hồi…" : "Thu hồi phiên"}
                  </button>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

const styles = {
  table: { width: "100%", borderCollapse: "collapse", fontSize: 14 },
  th: { textAlign: "left", borderBottom: "2px solid #ddd", padding: "8px 6px" },
  td: { borderBottom: "1px solid #eee", padding: "8px 6px", verticalAlign: "top" },
  currentRow: { background: "#eef6ff" },
  badge: {
    marginLeft: 8, padding: "2px 6px", borderRadius: 4,
    background: "#1d4ed8", color: "#fff", fontSize: 12,
  },
  revokeBtn: { background: "#dc2626", color: "#fff", border: "none", padding: "4px 10px", borderRadius: 4, cursor: "pointer" },
  error: { background: "#fee2e2", color: "#991b1b", padding: 10, borderRadius: 4, marginBottom: 12 },
  notice: { background: "#dcfce7", color: "#166534", padding: 10, borderRadius: 4, marginBottom: 12 },
};

