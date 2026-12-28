import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import api, { bindAuth, refreshSession, setAccessToken } from "../api/client";

const AuthContext = createContext(null);
const HEARTBEAT_MS = 10_000;
const STEP_UP_TTL_MS = 180_000; // phải khớp STEP_UP_TTL_SECONDS ở backend

/**
 * /auth/refresh chỉ trả access_token, nên sau khi F5 phải đọc thông tin hiển thị từ JWT.
 * Dữ liệu này chỉ dùng để vẽ giao diện; quyền thật luôn do server kiểm tra.
 * JWT không có is_2fa_enabled, vì vậy trường đó là undefined (chưa biết).
 */
function userFromToken(token) {
  const base64 = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
  const bytes = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
  const claims = JSON.parse(new TextDecoder().decode(bytes));
  return {
    id: Number(claims.sub),
    username: claims.username,
    role: claims.role,
    department: claims.department,
  };
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [accessToken, setToken] = useState(null);
  const [ready, setReady] = useState(false);
  const [endMessage, setEndMessage] = useState("");
  // Chỉ để hiện đồng hồ đếm ngược; server mới là nơi quyết định OTP còn hiệu lực hay không.
  const [stepUpUntil, setStepUpUntil] = useState(0);

  // F5 làm mất access token trong RAM, nên lúc mở trang thử đổi cookie lấy token mới.
  // StrictMode chạy effect hai lần khi dev; refreshSession() tự gộp thành một lệnh.
  useEffect(() => {
    let cancelled = false;
    bindAuth({
      onTokenChange: setToken,
      onSessionEnd: (message) => {
        setUser(null);
        setEndMessage(message);
      },
    });
    refreshSession()
      .then((data) => !cancelled && setUser(data.user ?? userFromToken(data.access_token)))
      .catch(() => {}) // chưa đăng nhập: hiện trang đăng nhập
      .finally(() => !cancelled && setReady(true));
    return () => {
      cancelled = true;
    };
  }, []);

  // Hỏi server định kỳ để phiên bị thu hồi từ xa thì trang này thoát ra ngay,
  // không đợi người dùng bấm gì. Interceptor trong client.js xử lý lỗi 401.
  const loggedIn = Boolean(user);
  useEffect(() => {
    if (!loggedIn) return undefined;
    const check = () => {
      if (document.visibilityState === "visible") api.get("/sessions").catch(() => {});
    };
    const id = setInterval(check, HEARTBEAT_MS);
    document.addEventListener("visibilitychange", check);
    return () => {
      clearInterval(id);
      document.removeEventListener("visibilitychange", check);
    };
  }, [loggedIn]);

  /** Trả về true nếu đã đăng nhập, false nếu server yêu cầu thêm OTP. */
  const login = useCallback(async (username, password, otpCode) => {
    const body = { username, password };
    if (otpCode) body.otp_code = otpCode;
    const { data } = await api.post("/auth/login", body);
    if (data.requires_2fa) return false;
    setAccessToken(data.access_token);
    setEndMessage("");
    setStepUpUntil(0);
    setUser(data.user);
    return true;
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.post("/auth/logout");
      setEndMessage("");
    } catch {
      // Phiên có thể đã bị thu hồi: vẫn đăng xuất, và giữ lý do do interceptor ghi lại.
    }
    setAccessToken(null);
    setUser(null);
  }, []);

  const markTwoFactorEnabled = useCallback(
    () => setUser((u) => ({ ...u, is_2fa_enabled: true })),
    []
  );

  const markStepUp = useCallback(
    (valid) => setStepUpUntil(valid ? Date.now() + STEP_UP_TTL_MS : 0),
    []
  );

  const value = useMemo(
    () => ({
      user, accessToken, ready, endMessage, stepUpUntil,
      login, logout, markTwoFactorEnabled, markStepUp,
    }),
    [user, accessToken, ready, endMessage, stepUpUntil, login, logout, markTwoFactorEnabled, markStepUp]
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export const useAuth = () => useContext(AuthContext);
