import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import api, { errorCode, errorMessage } from "../api/client";
import { useAuth } from "../context/AuthContext";
import OtpInput from "./OtpInput";
import { Stamp } from "./Visuals";

/** Hộp thoại xác thực nâng cao: nhập lại OTP khi mở tài liệu Mật hoặc đổi ngữ cảnh. */
export default function StepUpModal({ reason, onSuccess, onCancel }) {
  const { user, markStepUp } = useAuth();
  const dialog = useRef(null);
  const [otp, setOtp] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [needSetup, setNeedSetup] = useState(user?.is_2fa_enabled === false);

  useEffect(() => {
    const el = dialog.current;
    el.showModal(); // <dialog> tự giữ tiêu điểm bàn phím và đóng bằng phím Esc
    return () => el.close();
  }, []);

  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api.post("/auth/step-up", { otp_code: otp });
      markStepUp(true);
      onSuccess();
    } catch (err) {
      // Server trả FORBIDDEN khi tài khoản chưa bật 2FA
      if (errorCode(err) === "FORBIDDEN") setNeedSetup(true);
      setError(errorMessage(err));
      setOtp("");
      setBusy(false);
    }
  }

  return (
    <dialog
      ref={dialog}
      aria-labelledby="stepup-title"
      onCancel={(e) => {
        e.preventDefault();
        onCancel();
      }}
    >
      <Stamp level="CONFIDENTIAL">Cần OTP</Stamp>
      <h2 id="stepup-title">Xác thực lại để tiếp tục</h2>
      <p>{reason}</p>
      {!needSetup ? (
        <form onSubmit={submit}>
          <label className="field">
            Mã OTP trong ứng dụng xác thực
            <OtpInput value={otp} onChange={setOtp} autoFocus />
          </label>
          {error && <p className="alert" role="alert">{error}</p>}
          <div className="actions">
            <button type="button" onClick={onCancel}>Hủy</button>
            <button className="primary" disabled={busy || otp.length !== 6}>
              {busy ? "Đang kiểm tra…" : "Xác nhận"}
            </button>
          </div>
        </form>
      ) : (
        <>
          <p className="alert">Tài khoản của bạn chưa bật xác thực 2 lớp nên chưa có mã OTP.</p>
          <div className="actions">
            <button type="button" onClick={onCancel}>Hủy</button>
            <Link className="button primary" to="/2fa">Bật xác thực 2 lớp</Link>
          </div>
        </>
      )}
    </dialog>
  );
}
