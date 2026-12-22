import { useCallback, useEffect, useRef, useState } from "react";
import api from "../api/client";
import { useAuth } from "../context/AuthContext";

const SEVERITIES = ["ALL", "INFO", "WARN", "CRITICAL"];
const REFRESH_MS = 5000;
const PAGE_LIMIT = 200;

// Các action đã chốt trong PROJECT_SPEC và tiêu chí (gợi ý cho ô lọc, vẫn gõ tự do được).
const KNOWN_ACTIONS = [
  "USER_REGISTER", "LOGIN_SUCCESS", "ACCOUNT_LOCKED", "2FA_ENABLED",
  "STEP_UP_SUCCESS", "STEP_UP_CHALLENGE", "DOC_ACCESS", "IDOR_OR_FORBIDDEN",
  "TOKEN_REUSE_DETECTED", "SESSION_REVOKED", "LOGOUT", "UNAUTHORIZED_AUDIT_ACCESS",
  "LOGIN_FAILED", "INVALID_TOTP",
];

const ROW_STYLE = {
  CRITICAL: { background: "#fee2e2" },
  WARN: { background: "#fff7ed" },
  INFO: {},
};
const BADGE_STYLE = {
  CRITICAL: { background: "#dc2626", color: "#fff" },
  WARN: { background: "#f59e0b", color: "#111" },
  INFO: { background: "#16a34a", color: "#fff" },
};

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

export default function AuditLogsPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === "ADMIN";

  const [severity, setSeverity] = useState("ALL");
  const [action, setAction] = useState("");
  const [username, setUsername] = useState("");
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [lastLoaded, setLastLoaded] = useState(null);
  const latestRequest = useRef(0);

  const loadLogs = useCallback(async () => {
    if (!isAdmin) return;
    const requestId = ++latestRequest.current; // chỉ nhận kết quả của lần gọi mới nhất
    setLoading(true);
    setError("");
    try {
      const params = {};
      if (severity !== "ALL") params.severity = severity;
      if (action.trim()) params.action = action.trim();
      // Backend (TV3) hỗ trợ ?username= và limit/offset, sắp xếp created_at DESC.
      if (username.trim()) params.username = username.trim();
      params.limit = PAGE_LIMIT;
      params.offset = 0;
      const res = await api.get("/audit-logs", { params });
      if (requestId !== latestRequest.current) return;
      const data = Array.isArray(res.data) ? res.data : res.data?.logs ?? res.data?.items ?? [];
      setLogs(data);
      setLastLoaded(new Date());
    } catch (err) {
      if (requestId !== latestRequest.current) return;
      if (err?.response?.status === 403) {
        setAutoRefresh(false);
        setError("Bạn không có quyền Quản trị để xem nhật ký kiểm toán.");
      } else {
        setError(errorMessage(err, "Không tải được nhật ký kiểm toán."));
      }
    } finally {
      if (requestId === latestRequest.current) setLoading(false);
    }
  }, [isAdmin, severity, action, username]);

  // Tải lại khi đổi bộ lọc (trì hoãn nhẹ khi đang gõ action/username).
  useEffect(() => {
    const t = setTimeout(loadLogs, 300);
    return () => clearTimeout(t);
  }, [loadLogs]);

  // Tự cập nhật mỗi 5 giây; dọn interval khi tắt hoặc rời trang.
  useEffect(() => {
    if (!autoRefresh || !isAdmin) return undefined;
    const id = setInterval(loadLogs, REFRESH_MS);
    return () => clearInterval(id);
  }, [autoRefresh, isAdmin, loadLogs]);

  if (!isAdmin) {
    return (
      <div style={{ padding: 24 }}>
        <h2>Nhật ký kiểm toán</h2>
        <div style={styles.error}>
          Trang này yêu cầu quyền Quản trị (ADMIN). Tài khoản của bạn không có quyền xem.
        </div>
      </div>
    );
  }

  const shown = logs;
  const criticalCount = shown.filter((l) => l.severity === "CRITICAL").length;

  return (
    <div style={{ padding: 24 }}>
      <h2>Nhật ký kiểm toán</h2>

      <div style={styles.toolbar}>
        <label>
          Mức độ:{" "}
          <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>{s === "ALL" ? "Tất cả" : s}</option>
            ))}
          </select>
        </label>
        <input
          placeholder="Lọc theo action (vd: TOKEN_REUSE_DETECTED)"
          list="audit-actions"
          value={action}
          onChange={(e) => setAction(e.target.value)}
          style={{ minWidth: 280 }}
        />
        <datalist id="audit-actions">
          {KNOWN_ACTIONS.map((a) => <option key={a} value={a} />)}
        </datalist>
        <input
          placeholder="Tìm theo username"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
        />
        <button onClick={loadLogs} disabled={loading}>
          {loading ? "Đang tải…" : "Làm mới"}
        </button>
        <label style={{ cursor: "pointer" }}>
          <input
            type="checkbox"
            checked={autoRefresh}
            onChange={(e) => setAutoRefresh(e.target.checked)}
          />{" "}
          Tự cập nhật mỗi 5 giây
        </label>
      </div>

      <div style={{ fontSize: 13, color: "#555", marginBottom: 8 }}>
        {shown.length} bản ghi
        {criticalCount > 0 && (
          <strong style={{ color: "#dc2626" }}> · {criticalCount} cảnh báo CRITICAL</strong>
        )}
        {lastLoaded && ` · Cập nhật lúc ${lastLoaded.toLocaleTimeString("vi-VN")}`}
      </div>

      {error && <div style={styles.error}>{error}</div>}

      <table style={styles.table}>
        <thead>
          <tr>
            <th style={styles.th}>Thời điểm</th>
            <th style={styles.th}>Mức độ</th>
            <th style={styles.th}>Hành động</th>
            <th style={styles.th}>Trạng thái</th>
            <th style={styles.th}>Tài khoản</th>
            <th style={styles.th}>Đối tượng</th>
            <th style={styles.th}>IP</th>
            <th style={styles.th}>User-Agent</th>
            <th style={styles.th}>Chi tiết</th>
          </tr>
        </thead>
        <tbody>
          {!loading && shown.length === 0 && (
            <tr><td style={styles.td} colSpan={9}>Không có bản ghi phù hợp.</td></tr>
          )}
          {shown.map((l) => (
            <tr key={l.id} style={ROW_STYLE[l.severity] || {}}>
              <td style={styles.td}>{formatTime(l.created_at)}</td>
              <td style={styles.td}>
              
                <span style={{ ...styles.badge, ...(BADGE_STYLE[l.severity] || {}) }}>
                  {l.severity}
                </span>
              </td>
              <td style={{ ...styles.td, fontWeight: l.severity === "CRITICAL" ? 700 : 400 }}>
                {l.action}
              </td>
              <td style={styles.td}>{l.status}</td>
              <td style={styles.td}>{l.username || "—"}</td>
              <td style={styles.td}>{l.target || "—"}</td>
              <td style={styles.td}>{l.ip_address || "—"}</td>
              <td style={{ ...styles.td, maxWidth: 220, wordBreak: "break-word" }}>{l.user_agent || "—"}</td>
              <td style={styles.td}>{l.detail || "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const styles = {
  toolbar: { display: "flex", flexWrap: "wrap", gap: 12, alignItems: "center", marginBottom: 12 },
  table: { width: "100%", borderCollapse: "collapse", fontSize: 13 },
  th: { textAlign: "left", borderBottom: "2px solid #ddd", padding: "8px 6px" },
  td: { borderBottom: "1px solid #eee", padding: "6px", verticalAlign: "top" },
  badge: { padding: "2px 6px", borderRadius: 4, fontSize: 12, fontWeight: 600 },
  error: { background: "#fee2e2", color: "#991b1b", padding: 10, borderRadius: 4, marginBottom: 12 },
};
