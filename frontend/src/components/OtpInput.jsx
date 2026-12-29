/** Ô nhập OTP: một ô duy nhất, 6 khung số được vẽ bằng CSS nên dán mã vẫn hoạt động. */
export default function OtpInput({ value, onChange, autoFocus }) {
  return (
    <input
      className="otp"
      value={value}
      onChange={(e) => onChange(e.target.value.replace(/\D/g, "").slice(0, 6))}
      inputMode="numeric"
      autoComplete="one-time-code"
      pattern="[0-9]{6}"
      title="Mã gồm 6 chữ số"
      autoFocus={autoFocus}
      required
    />
  );
}
