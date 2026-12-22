import { BrowserRouter, NavLink, Navigate, Outlet, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./context/AuthContext";
import AuditLogsPage from "./pages/AuditLogsPage";
import DocumentsPage from "./pages/DocumentsPage";
import LoginPage from "./pages/LoginPage";
import SessionsPage from "./pages/SessionsPage";
import Setup2FAPage from "./pages/Setup2FAPage";

const ROLE_LABEL = { STAFF: "Nhân viên", MANAGER: "Trưởng phòng", ADMIN: "Quản trị" };

function Layout() {
  const { user, logout } = useAuth();
  if (!user) return <Navigate to="/login" replace />;

  return (
    <>
      <header className="topbar">
        <span className="brand">Cổng tài liệu nội bộ</span>
        <nav>
          <NavLink to="/documents">Tài liệu</NavLink>
          <NavLink to="/sessions">Phiên đăng nhập</NavLink>
          <NavLink to="/2fa">Bảo mật 2 lớp</NavLink>
          {user.role === "ADMIN" && <NavLink to="/audit-logs">Nhật ký</NavLink>}
        </nav>
        <div className="account">
          <span>
            <strong>{user.username}</strong> {ROLE_LABEL[user.role]}, {user.department}
          </span>
          <button onClick={logout}>Đăng xuất</button>
        </div>
      </header>
      <main>
        <Outlet />
      </main>
    </>
  );
}

function AppRoutes() {
  const { ready } = useAuth();
  if (!ready) return <p className="loading">Đang kiểm tra phiên đăng nhập…</p>;

  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route element={<Layout />}>
        <Route path="/documents" element={<DocumentsPage />} />
        <Route path="/sessions" element={<SessionsPage />} />
        <Route path="/2fa" element={<Setup2FAPage />} />
        <Route path="/audit-logs" element={<AuditLogsPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/documents" replace />} />
    </Routes>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <AppRoutes />
      </AuthProvider>
    </BrowserRouter>
  );
}
