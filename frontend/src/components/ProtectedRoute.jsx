import { Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '../lib/auth.jsx';

export default function ProtectedRoute({ children, minRole = 'VIEWER' }) {
  const { isAuthenticated, hasRole } = useAuth();
  const location = useLocation();

  if (!isAuthenticated) {
    return <Navigate to="/login" state={{ from: location.pathname }} replace />;
  }
  if (!hasRole(minRole)) {
    return (
      <div className="main">
        <div className="empty-state">
          You don't have permission to view this page ({minRole} role or higher required).
        </div>
      </div>
    );
  }
  return children;
}
