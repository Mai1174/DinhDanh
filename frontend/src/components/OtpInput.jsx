/** Ô nhập mã OTP: chỉ nhận 6 chữ số, hiện bàn phím số trên điện thoại. */
export default function OtpInput({ value, onChange, ...rest }) {
  return (
    <input
      className="otp"
      value={value}
      onChange={(e) => onChange(e.target.value.replace(/\D/g, "").slice(0, 6))}
      inputMode="numeric"
      autoComplete="one-time-code"
      placeholder="000000"
      pattern="[0-9]{6}"
      title="Mã gồm 6 chữ số"
      required
      {...rest}
    />
  );
}
