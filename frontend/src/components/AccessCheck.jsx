import { useAuth } from "../context/AuthContext";
import { Icon } from "./Visuals";

export const ROLE_LABEL = { STAFF: "Nhân viên", MANAGER: "Trưởng phòng", ADMIN: "Quản trị" };

/** Ba bước server kiểm tra trước khi trả nội dung, theo đúng thứ tự ở backend. */
export default function AccessCheck({ status, level, otpActive }) {
  const { user } = useAuth();
  const denied = status === "denied";
  const waiting = status === "step-up" || status === "expired";

  let otp = ["pass", "Không yêu cầu"];
  if (denied) otp = ["idle", "Chưa xét tới"];
  else if (waiting) otp = ["wait", "Đang chờ mã OTP"];
  else if (otpActive || level === "CONFIDENTIAL") otp = ["pass", "Còn hiệu lực"];

  const steps = [
    ["Đăng nhập", "pass", user.username],
    ["Quyền đọc", denied ? "fail" : "pass", `${ROLE_LABEL[user.role]}, ${user.department}`],
    ["Xác thực lại", ...otp],
  ];
  const icon = { pass: "check", fail: "cross", wait: "wait", idle: "lock" };

  return (
    <ol className="checks">
      {steps.map(([name, state, note]) => (
        <li key={name} className={state}>
          <Icon name={icon[state]} />
          <span><strong>{name}</strong><small>{note}</small></span>
        </li>
      ))}
    </ol>
  );
}
