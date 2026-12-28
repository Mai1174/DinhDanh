import { useState } from "react";
import { Link } from "react-router-dom";
import api, { errorCode, errorMessage } from "../api/client";
import OtpInput from "../components/OtpInput";
import { useAuth } from "../context/AuthContext";

export default function Setup2FAPage() {
  const { user, markTwoFactorEnabled } = useAuth();
  const [setup, setSetup] = useState(null); // { secret, qr_base64 }
  const [otp, setOtp] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function run(action) {
    setBusy(true);
    setError("");
    try {
      await action();
    } catch (err) {
      setError(errorMessage(err));
      setOtp("");
    } finally {
      setBusy(false);
    }
  }

  const start = () =>
    run(async () => {
      try {
        setSetup((await api.post("/auth/2fa/setup")).data);
      } catch (err) {
        // Server từ chối tạo khóa mới vì tài khoản đã bật 2FA từ trước
        if (errorCode(err) !== "FORBIDDEN") throw err;
        markTwoFactorEnabled();
      }
    });

  const verify = (e) => {
    e.preventDefault();
    run(async () => {
      await api.post("/auth/2fa/verify", { otp_code: otp });
      markTwoFactorEnabled();
    });
  };

  return (
    <section className="page twofa">
      <h1>Bảo mật 2 lớp</h1>

      {user.is_2fa_enabled ? (
        <>
          <p className="success" role="status">Tài khoản đã bật xác thực 2 lớp.</p>
          <p>
            Từ lần đăng nhập sau, bạn cần thêm mã OTP. Tài liệu Mật cũng sẽ hỏi lại mã này;
            nhập đúng thì trong 3 phút không phải nhập lại, trừ khi bạn đổi mạng hoặc trình duyệt.
          </p>
          <Link className="button primary" to="/documents">Đến danh sách tài liệu</Link>
        </>
      ) : !setup ? (
        <>
          <p>
            Khi bật, đăng nhập cần cả mật khẩu và mã 6 số trên điện thoại của bạn. Đây cũng là
            điều kiện để mở tài liệu Mật.
          </p>
          <p>Cài sẵn Google Authenticator hoặc ứng dụng tương tự trên điện thoại trước khi bắt đầu.</p>
          <button className="primary" onClick={start} disabled={busy}>
            {busy ? "Đang tạo mã…" : "Tạo mã QR"}
          </button>
        </>
      ) : (
        <form onSubmit={verify} className="setup">
          <img className="qr" src={setup.qr_base64} alt="Mã QR để thiết lập xác thực 2 lớp" />
          <ol className="steps">
            <li>
              Quét mã này bằng ứng dụng xác thực.
              <details>
                <summary>Không quét được? Nhập khóa bằng tay</summary>
                <code className="secret">{setup.secret}</code>
              </details>
            </li>
            <li>
              <label className="field">
                Nhập mã 6 số đang hiện trong ứng dụng.
                <OtpInput value={otp} onChange={setOtp} />
              </label>
              <button className="primary" disabled={busy || otp.length !== 6}>
                {busy ? "Đang kiểm tra…" : "Bật xác thực 2 lớp"}
              </button>
            </li>
          </ol>
        </form>
      )}
      {error && <p className="alert" role="alert">{error}</p>}
    </section>
  );
}
