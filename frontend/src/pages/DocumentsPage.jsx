import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import api, { errorCode, errorMessage, setDemoIp } from "../api/client";
import StepUpModal from "../components/StepUpModal";
import { useAuth } from "../context/AuthContext";

const LEVEL = { PUBLIC: "Công khai", INTERNAL: "Nội bộ", CONFIDENTIAL: "Mật" };
const DEPARTMENT = { ALL: "Toàn công ty", SALES: "Phòng SALES", IT_SEC: "Phòng IT_SEC" };

const Level = ({ value }) => <span className={`level ${value.toLowerCase()}`}>{LEVEL[value]}</span>;

export default function DocumentsPage() {
  const { user } = useAuth();
  const [docs, setDocs] = useState(null);
  const [listError, setListError] = useState("");
  const [selected, setSelected] = useState(null);
  const [view, setView] = useState({ status: "empty" });
  const latest = useRef(0);

  useEffect(() => {
    api
      .get("/documents")
      .then((res) => setDocs(res.data))
      .catch((err) => setListError(errorMessage(err)));
  }, []);

  async function open(doc) {
    const request = ++latest.current; // bấm nhanh nhiều tài liệu thì chỉ hiện kết quả cuối
    setSelected(doc);
    setView({ status: "loading" });
    let next;
    try {
      next = { status: "ok", doc: (await api.get(`/documents/${doc.id}`)).data };
    } catch (err) {
      const status = { STEP_UP_REQUIRED: "step-up", FORBIDDEN: "denied" }[errorCode(err)];
      next = { status: status || "error", message: errorMessage(err) };
    }
    if (request === latest.current) setView(next);
  }

  return (
    <section className="page">
      <h1>Tài liệu</h1>
      {user.is_2fa_enabled === false && (
        <p className="hint">
          Tài khoản chưa bật xác thực 2 lớp, nên bạn chưa mở được tài liệu Mật.{" "}
          <Link to="/2fa">Bật ngay</Link>
        </p>
      )}
      {listError && <p className="alert" role="alert">{listError}</p>}

      <div className="library">
        <ul className="doc-list">
          {docs?.map((doc) => (
            <li key={doc.id}>
              <button
                className={doc.id === selected?.id ? "doc selected" : "doc"}
                aria-current={doc.id === selected?.id || undefined}
                onClick={() => open(doc)}
              >
                <span className="doc-title">{doc.title}</span>
                <span className="doc-meta">
                  <Level value={doc.classification} /> {DEPARTMENT[doc.department]}
                </span>
              </button>
            </li>
          ))}
        </ul>

        <article className="reader" aria-live="polite">
          {view.status === "empty" && <p className="muted">Chọn một tài liệu để đọc.</p>}
          {view.status === "loading" && <p className="muted">Đang mở…</p>}
          {view.status === "ok" && (
            <>
              <Level value={view.doc.classification} />
              <h2>{view.doc.title}</h2>
              <div className="content">{view.doc.content}</div>
            </>
          )}
          {view.status === "denied" && (
            <div className="alert">
              <strong>{view.message}.</strong> Lần truy cập này đã được ghi vào nhật ký bảo mật.
            </div>
          )}
          {view.status === "step-up" && (
            <p className="muted">Tài liệu đang chờ xác thực lại.</p>
          )}
          {view.status === "error" && <p className="alert">{view.message}</p>}
        </article>
      </div>

      <DemoTools />

      {view.status === "step-up" && (
        <StepUpModal
          reason={`${view.message}.`}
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
