import { NavLink } from 'react-router-dom';
import { useAuth } from '../lib/auth.jsx';

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', minRole: 'VIEWER' },
  { to: '/findings', label: 'Findings', minRole: 'VIEWER' },
  { to: '/attack-paths', label: 'Attack paths', minRole: 'VIEWER' },
  { to: '/principals', label: 'Users & computers', minRole: 'VIEWER' },
  { to: '/groups', label: 'Groups', minRole: 'VIEWER' },
  { to: '/audit-log', label: 'Audit log', minRole: 'ADMIN' },
];

export default function Sidebar() {
  const { username, role, logout, hasRole } = useAuth();

  return (
    <div className="sidebar">
      <div className="brand">
        <span className="brand-mark">🛡</span>
        Wardline
      </div>

      <nav className="nav">
        {NAV_ITEMS.filter((item) => hasRole(item.minRole)).map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.to === '/'}
            className={({ isActive }) => (isActive ? 'active' : undefined)}
          >
            {item.label}
          </NavLink>
        ))}
      </nav>

      <div className="sidebar-footer">
        <div>{username}</div>
        <div>{role}</div>
        <button
          type="button"
          className="secondary"
          style={{ marginTop: 10, width: '100%' }}
          onClick={logout}
        >
          Sign out
        </button>
      </div>
    </div>
  );
}
