// Các hình vẽ dùng chung: biểu tượng, con dấu mức mật, dòng chữ bị che, chữ in chìm.
import { useState } from "react";

const PATHS = {
  doc: "M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6",
  devices: "M3 5h13v9H3zM7 18h5M18 9h3v10h-5v-3",
  shield: "M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6zM9 12l2 2 4-4",
  log: "M4 6h2M4 12h2M4 18h2M9 6h11M9 12h11M9 18h7",
  lock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 017 0v3",
  check: "M5 12l5 5 9-10",
  cross: "M6 6l12 12M18 6L6 18",
  wait: "M12 7v5l3 2M12 3a9 9 0 100 18 9 9 0 000-18",
};

export const Icon = ({ name }) => (
  <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
    <path d={PATHS[name]} />
  </svg>
);

export const LEVEL = { PUBLIC: "Công khai", INTERNAL: "Nội bộ", CONFIDENTIAL: "Mật" };

export const Stamp = ({ level, children }) => (
  <span className={`stamp ${level.toLowerCase()}`}>{children || LEVEL[level]}</span>
);

/** Các vạch đen chỉ là hình vẽ. Nội dung thật chưa hề được server gửi về lúc này. */
const WIDTHS = [92, 78, 96, 64, 88, 71, 94, 42];
export const Redacted = () => (
  <div className="redacted" aria-hidden="true">
    {WIDTHS.map((w, i) => <i key={i} style={{ width: `${w}%` }} />)}
  </div>
);

/** Tên người đọc và giờ mở in chìm trên tài liệu: ai chụp màn hình thì lần ra được. */
export const Watermark = ({ username }) => {
  const [openedAt] = useState(() => new Date().toLocaleString("vi-VN"));
  return (
    <div className="watermark" aria-hidden="true">
      {Array.from({ length: 40 }, (_, i) => <span key={i}>{username} {openedAt}</span>)}
    </div>
  );
};
