import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import api, { errorCode, errorMessage, setDemoIp } from "../api/client";
import AccessCheck from "../components/AccessCheck";
import StepUpModal from "../components/StepUpModal";
import { Icon, LEVEL, Redacted, Stamp, Watermark } from "../components/Visuals";
import { useAuth } from "../context/AuthContext";

const DEPARTMENT = { ALL: "Toàn công ty", SALES: "Phòng SALES", IT_SEC: "Phòng IT_SEC" };
const sentence = (text) => text.replace(/\.*$/, "."); // có câu server đã có sẵn dấu chấm

/** Số giây còn lại tới thời điểm `until`. */
function useSecondsLeft(until) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    setNow(Date.now());
    if (until <= Date.now()) return undefined;
    const id = setInterval(() => setNow(Date.now()), 500);
    return () => clearInterval(id);
  }, [until]);
  return Math.max(0, Math.ceil((until - now) / 1000));
}

export default function DocumentsPage() {
  const { user, stepUpUntil, markStepUp } = useAuth();
  const [docs, setDocs] = useState(null);
  const [listError, setListError] = useState("");
  const [search, setSearch] = useState("");
  const [level, setLevel] = useState("");
  const [selected, setSelected] = useState(null);
  const [view, setView] = useState({ status: "empty" });
  const latest = useRef(0);
  const desk = useRef(null);
  const secondsLeft = useSecondsLeft(stepUpUntil);

  useEffect(() => {
    api
      .get("/documents")
      .then((res) => setDocs(res.data))
      .catch((err) => setListError(errorMessage(err)));
  }, []);

  // Hết 3 phút thì cất nội dung Mật khỏi màn hình, phòng khi người dùng rời máy.
  useEffect(() => {
    if (!stepUpUntil) return undefined;
    const id = setTimeout(() => {
      setView((v) =>
        v.status === "ok" && v.doc.classification === "CONFIDENTIAL" ? { status: "expired" } : v
      );
    }, stepUpUntil - Date.now());
    return () => clearTimeout(id);
  }, [stepUpUntil]);

  async function open(doc) {
    const request = ++latest.current; // bấm nhanh nhiều tài liệu thì chỉ hiện kết quả cuối
    setSelected(doc);
    setView({ status: "loading" });
    // Trên điện thoại, tài liệu nằm dưới danh sách nên cuộn xuống cho người dùng thấy
    if (window.matchMedia("(max-width: 56rem)").matches) desk.current.scrollIntoView();
    let next;
    try {
      next = { status: "ok", doc: (await api.get(`/documents/${doc.id}`)).data };
    } catch (err) {
      const status = { STEP_UP_REQUIRED: "step-up", FORBIDDEN: "denied" }[errorCode(err)];
      next = { status: status || "error", message: errorMessage(err) };
    }
    if (request !== latest.current) return;
    if (next.status === "step-up") markStepUp(false);
    setView(next);
  }

  const shown = docs?.filter(
    (d) => (!level || d.classification === level) && d.title.toLowerCase().includes(search.trim().toLowerCase())
  );

  return (
    <section className="library">
      <div className="shelf">
        <h1>Tài liệu</h1>
        <input
          type="search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Tìm theo tên"
          aria-label="Tìm theo tên"
        />
        <div className="filters" role="group" aria-label="Lọc theo mức mật">
          {["", "PUBLIC", "INTERNAL", "CONFIDENTIAL"].map((value) => (
            <button key={value} type="button" aria-pressed={level === value} onClick={() => setLevel(value)}>
              {LEVEL[value] || "Tất cả"}
            </button>
          ))}
        </div>
        {listError && <p className="alert" role="alert">{listError}</p>}
        <ul className="doc-list">
          {shown?.map((doc) => (
            <li key={doc.id}>
              <button
                className={doc.id === selected?.id ? "doc selected" : "doc"}
                aria-current={doc.id === selected?.id || undefined}
                onClick={() => open(doc)}
              >
                <span className="doc-title">{doc.title}</span>
                <span className="doc-meta">
                  <span className={`level ${doc.classification.toLowerCase()}`}>
                    {doc.classification === "CONFIDENTIAL" && <Icon name="lock" />}
                    {LEVEL[doc.classification]}
                  </span>
                  {DEPARTMENT[doc.department]}
                </span>
              </button>
            </li>
          ))}
        </ul>
        {shown?.length === 0 && <p className="none">Không có tài liệu phù hợp.</p>}
      </div>

      <div className="desk" ref={desk}>
        {user.is_2fa_enabled === false && (
          <p className="hint">
            Tài khoản chưa bật xác thực 2 lớp, nên bạn chưa mở được tài liệu Mật.{" "}
            <Link to="/2fa">Bật ngay</Link>
          </p>
        )}
        {["ok", "denied", "step-up", "expired"].includes(view.status) && (
          <AccessCheck status={view.status} level={selected.classification} otpActive={secondsLeft > 0} />
        )}

        <article className="sheet reader" aria-live="polite">
          {view.status === "empty" && (
            <div className="blank">
              <Icon name="doc" />
              <p>Chọn một tài liệu để đọc.</p>
            </div>
          )}
          {view.status === "error" && <p className="alert">{view.message}</p>}
          {view.status === "ok" && <Watermark key={view.doc.id} username={user.username} />}
          {selected && view.status !== "empty" && view.status !== "error" && (
            <Paper doc={selected} view={view} onReopen={() => open(selected)} />
          )}
          {view.status === "ok" && view.doc.classification === "CONFIDENTIAL" && secondsLeft > 0 && (
            <p className="timer">
              <span style={{ width: `${(secondsLeft / 180) * 100}%` }} />
              Tự che lại sau {Math.floor(secondsLeft / 60)}:{String(secondsLeft % 60).padStart(2, "0")}
            </p>
          )}
        </article>

        <DemoTools />
      </div>

      {view.status === "step-up" && (
        <StepUpModal
          reason={sentence(view.message)}
          onSuccess={() => open(selected)}
          onCancel={() => {
            setSelected(null);
            setView({ status: "empty" });
          }}
        />
      )}
    </section>
  );
}

function Paper({ doc, view, onReopen }) {
  const secret = doc.classification === "CONFIDENTIAL";
  return (
    <>
      <header>
        <div>
          <p className="doc-no">Tài liệu số {doc.id}, {DEPARTMENT[doc.department]}</p>
          <h2>{doc.title}</h2>
        </div>
        <Stamp key={doc.id} level={doc.classification} />
      </header>
      {view.status === "ok" ? (
        <div className={secret ? "content reveal" : "content"}>
          {view.doc.content.split("\n").map((line, i) => (
            <p key={i} style={{ "--i": i }}><span>{line}</span></p>
          ))}
        </div>
      ) : (
        <Redacted />
      )}
      {view.status === "loading" && <p className="muted">Đang mở…</p>}
      {view.status === "denied" && (
        <div className="alert">
          <strong>{sentence(view.message)}</strong> Lần truy cập này đã được ghi vào nhật ký bảo mật.
        </div>
      )}
      {view.status === "step-up" && <p className="muted">Tài liệu đang chờ xác thực lại.</p>}
      {view.status === "expired" && (
        <div className="hint">
          Đã quá 3 phút kể từ lần nhập OTP, nên nội dung được che lại.{" "}
          <button type="button" onClick={onReopen}>Mở lại tài liệu</button>
        </div>
      )}
    </>
  );
}

/** Chạy trên một máy thì IP luôn là 127.0.0.1, nên cần giả lập để demo bước đổi ngữ cảnh. */
function DemoTools() {
  const [ip, setIp] = useState("");
  const [active, setActive] = useState("");
  useEffect(() => () => setDemoIp(""), []);

  const apply = (value) => {
    setDemoIp(value);
    setActive(value.trim());
    setIp(value);
  };

  return (
    <details className="demo">
      <summary>Công cụ demo: giả lập đổi mạng</summary>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          apply(ip);
        }}
      >
        <label>
          IP giả lập{" "}
          <input value={ip} onChange={(e) => setIp(e.target.value)} placeholder="198.51.100.7" />
        </label>
        <button>Áp dụng</button>
        {active && <button type="button" onClick={() => apply("")}>Về IP thật</button>}
        <span role="status">
          {active ? `Đang gửi yêu cầu với IP ${active}. Mở lại tài liệu để xem kết quả.` : ""}
        </span>
      </form>
    </details>
  );
}
