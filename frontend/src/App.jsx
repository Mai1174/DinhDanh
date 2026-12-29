import { BrowserRouter, NavLink, Navigate, Outlet, Route, Routes } from "react-router-dom";
import { ROLE_LABEL } from "./components/AccessCheck";
import { Icon } from "./components/Visuals";
import { AuthProvider, useAuth } from "./context/AuthContext";
import AuditLogsPage from "./pages/AuditLogsPage";
import DocumentsPage from "./pages/DocumentsPage";
import LoginPage from "./pages/LoginPage";
import SessionsPage from "./pages/SessionsPage";
import Setup2FAPage from "./pages/Setup2FAPage";

function Layout() {
  const { user, logout } = useAuth();
  if (!user) return <Navigate to="/login" replace />;

  return (
    <>
      <header className="topbar">
        <span className="brand">Cổng tài liệu nội bộ</span>
        <nav>
          <NavLink to="/documents"><Icon name="doc" />Tài liệu</NavLink>
          <NavLink to="/sessions"><Icon name="devices" />Phiên đăng nhập</NavLink>
          <NavLink to="/2fa"><Icon name="shield" />Bảo mật 2 lớp</NavLink>
          {user.role === "ADMIN" && <NavLink to="/audit-logs"><Icon name="log" />Nhật ký</NavLink>}
        </nav>
        <div className="account">
          <span className="avatar" aria-hidden="true">{user.username[0].toUpperCase()}</span>
          <span className="who">
            <strong>{user.username}</strong>
            <small>{ROLE_LABEL[user.role]}, {user.department}</small>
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
