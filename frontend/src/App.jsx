import { Routes, Route } from 'react-router-dom';
import { useAuth } from './lib/auth.jsx';
import ProtectedRoute from './components/ProtectedRoute.jsx';
import Sidebar from './components/Sidebar.jsx';
import Login from './pages/Login.jsx';
import Dashboard from './pages/Dashboard.jsx';
import Findings from './pages/Findings.jsx';
import AttackPaths from './pages/AttackPaths.jsx';
import Principals from './pages/Principals.jsx';
import Groups from './pages/Groups.jsx';
import AuditLog from './pages/AuditLog.jsx';

function Shell({ children }) {
  return (
    <div className="app-shell">
      <Sidebar />
      {children}
    </div>
  );
}

export default function App() {
  const { isAuthenticated } = useAuth();

  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route
        path="/*"
        element={
          isAuthenticated ? (
            <Shell>
              <Routes>
                <Route path="/" element={<ProtectedRoute><Dashboard /></ProtectedRoute>} />
                <Route path="/findings" element={<ProtectedRoute><Findings /></ProtectedRoute>} />
                <Route path="/attack-paths" element={<ProtectedRoute><AttackPaths /></ProtectedRoute>} />
                <Route path="/principals" element={<ProtectedRoute><Principals /></ProtectedRoute>} />
                <Route path="/groups" element={<ProtectedRoute><Groups /></ProtectedRoute>} />
                <Route
                  path="/audit-log"
                  element={<ProtectedRoute minRole="ADMIN"><AuditLog /></ProtectedRoute>}
                />
              </Routes>
            </Shell>
          ) : (
            <ProtectedRoute><div /></ProtectedRoute>
          )
        }
      />
    </Routes>
  );
}
