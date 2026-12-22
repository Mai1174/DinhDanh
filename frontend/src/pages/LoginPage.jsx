import { useState } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { errorCode, errorMessage } from "../api/client";
import OtpInput from "../components/OtpInput";
import { useAuth } from "../context/AuthContext";

export default function LoginPage() {
  const { user, login, endMessage } = useAuth();
  const location = useLocation();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [otp, setOtp] = useState("");
  const [needOtp, setNeedOtp] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  if (user) return <Navigate to="/documents" replace />;

  const notice = location.state?.message || endMessage;

  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const done = await login(username.trim(), password, needOtp ? otp : undefined);
      if (!done) setNeedOtp(true);
    } catch (err) {
      setError(errorMessage(err));
      setOtp("");
      // Sai mật khẩu ở bước OTP (hoặc bị khóa) thì quay về bước đầu
      if (errorCode(err) !== "INVALID_TOTP") setNeedOtp(false);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login">
      <form onSubmit={submit}>
        <h1>Cổng tài liệu nội bộ</h1>
        {notice && !error && !needOtp && <p className="alert" role="status">{notice}</p>}

        {needOtp ? (
          <>
            <p>
              Mật khẩu đúng. Mở ứng dụng xác thực trên điện thoại và nhập mã của{" "}
              <strong>{username}</strong>.
            </p>
            <label className="field">
              Mã OTP
              <OtpInput value={otp} onChange={setOtp} autoFocus />
            </label>
          </>
        ) : (
          <>
            <label className="field">
              Tên đăng nhập
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="username"
                autoCapitalize="none"
                autoFocus
                required
              />
            </label>
            <label className="field">
              Mật khẩu
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                required
              />
            </label>
          </>
        )}

        {error && <p className="alert" role="alert">{error}</p>}
        <button className="primary wide" disabled={busy}>
          {busy ? "Đang kiểm tra…" : needOtp ? "Xác nhận" : "Đăng nhập"}
        </button>
        {needOtp && (
          <button type="button" className="link" onClick={() => setNeedOtp(false)}>
            Dùng tài khoản khác
          </button>
        )}
      </form>
    </div>
  );
}
