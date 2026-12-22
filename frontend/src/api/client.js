import axios from "axios";

// Access token chỉ nằm trong biến này (RAM). Cấm localStorage/sessionStorage: nếu trang dính
// XSS, mã độc sẽ đọc được ngay. Refresh token nằm trong cookie HttpOnly, JavaScript không thấy.
let accessToken = null;
let demoIp = "";
let onTokenChange = () => {};
let onSessionEnd = () => {};

export function setAccessToken(token) {
  accessToken = token;
  onTokenChange(token);
}

/** AuthContext đăng ký để biết khi token đổi hoặc phiên kết thúc. */
export function bindAuth(handlers) {
  onTokenChange = handlers.onTokenChange;
  onSessionEnd = handlers.onSessionEnd;
}

/** Phục vụ demo: giả lập đổi mạng bằng header X-Demo-IP. */
export function setDemoIp(ip) {
  demoIp = ip.trim();
}

const api = axios.create({ baseURL: "/api", withCredentials: true });

api.interceptors.request.use((config) => {
  if (accessToken) config.headers.Authorization = `Bearer ${accessToken}`;
  if (demoIp) config.headers["X-Demo-IP"] = demoIp;
  return config;
});

// ---- Làm mới token -------------------------------------------------------------------
// Mỗi refresh token chỉ dùng được MỘT lần. Nếu hai request cùng tự gọi /auth/refresh, lệnh
// thứ hai gửi token đã cũ và server sẽ tưởng là bị trộm. Vì vậy chỉ một lệnh được gửi đi,
// các request còn lại xếp hàng chờ kết quả.
let isRefreshing = false;
let waiting = [];

async function callRefresh() {
  const send = () => axios.post("/api/auth/refresh", null, { withCredentials: true });
  // Các tab dùng chung cookie nên cũng phải xếp hàng với nhau.
  const res = navigator.locks
    ? await navigator.locks.request("mini-iam-refresh", send)
    : await send();
  return res.data;
}

export async function refreshSession() {
  if (isRefreshing) {
    return new Promise((resolve, reject) => waiting.push({ resolve, reject }));
  }
  isRefreshing = true;
  try {
    const data = await callRefresh();
    setAccessToken(data.access_token);
    waiting.forEach((w) => w.resolve(data));
    return data;
  } catch (err) {
    waiting.forEach((w) => w.reject(err));
    throw err;
  } finally {
    waiting = [];
    isRefreshing = false;
  }
}

export const errorCode = (err) => err?.response?.data?.error_code;

const SESSION_DEAD = ["TOKEN_EXPIRED", "SESSION_REVOKED", "TOKEN_REUSE_DETECTED"];

function endSession(err) {
  setAccessToken(null);
  onSessionEnd(err.response.data.message);
}

api.interceptors.response.use(null, async (err) => {
  const code = errorCode(err);
  const { config } = err;

  if (code === "TOKEN_EXPIRED" && config && !config._retried) {
    config._retried = true;
    // Token đã được request khác làm mới trong lúc request này đang bay: gửi lại luôn.
    const alreadyRefreshed =
      accessToken && config.headers.Authorization !== `Bearer ${accessToken}`;
    if (!alreadyRefreshed) {
      try {
        await refreshSession();
      } catch (refreshErr) {
        // Mất mạng hay backend tắt (không có mã lỗi) thì không đăng xuất người dùng.
        if (SESSION_DEAD.includes(errorCode(refreshErr))) endSession(refreshErr);
        throw refreshErr;
      }
    }
    return api(config);
  }

  if (SESSION_DEAD.includes(code)) endSession(err);
  throw err;
});

/** Đổi lỗi axios thành câu tiếng Việt để hiển thị. */
export function errorMessage(err) {
  if (err?.response?.data?.message) return err.response.data.message;
  return "Không kết nối được máy chủ. Kiểm tra backend đã chạy ở cổng 8000 chưa.";
}

export default api;
