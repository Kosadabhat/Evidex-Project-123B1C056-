/**
 * Layout Component
 *
 * Shared layout with navigation sidebar for authenticated pages
 */

import React from 'react';
import { Link, useNavigate, useLocation } from 'react-router-dom';
import { useAuth } from '../auth/useAuth';
import { getUserRole } from '../utils/getUserRole';
import { logoutSession } from '../api/auth.api';

interface LayoutProps {
  children: React.ReactNode;
}

const Layout: React.FC<LayoutProps> = ({ children }) => {
  const navigate = useNavigate();
  const location = useLocation();
  const { user, logout } = useAuth();
  const userRole = getUserRole();

  const handleLogout = async () => {
    try {
      await logoutSession();
    } catch (err) {
      console.warn('Server-side logout failed, continuing local logout.', err);
    }
    logout();
    navigate('/login');
  };

  const isActive = (path: string): boolean => {
    return location.pathname === path;
  };

  const getLinkClassName = (path: string): string => {
    if (isActive(path)) {
      return 'nav-link nav-link-active';
    }
    return 'nav-link';
  };

  return (
    <div className="app-shell">
      <aside className="app-sidebar">
        <div className="app-sidebar-head">
          <h2 className="app-brand">EVIDEX</h2>
          <p className="app-brand-sub">Digital Evidence Console</p>
          <span className="app-role-chip">{userRole?.toUpperCase() || 'USER'}</span>
        </div>

        <nav className="app-nav" aria-label="Main navigation">
          <Link to="/dashboard" className={getLinkClassName('/dashboard')}>
            Dashboard
          </Link>

          <Link to="/evidence" className={getLinkClassName('/evidence')}>
            Evidence
          </Link>

          <Link to="/cases" className={getLinkClassName('/cases')}>
            Cases
          </Link>

          {userRole === 'admin' && (
            <Link to="/alerts" className={getLinkClassName('/alerts')}>
              Alerts
            </Link>
          )}

          {(userRole === 'admin' || userRole === 'auditor' || userRole === 'compliance_officer') && (
            <Link to="/incidents" className={getLinkClassName('/incidents')}>
              Incidents
            </Link>
          )}

          <Link to="/reports" className={getLinkClassName('/reports')}>
            Reports
          </Link>

          <Link to="/security" className={getLinkClassName('/security')}>
            Security
          </Link>
        </nav>

        <div className="app-user-panel">
          <div className="app-user-role">
            Signed in as <strong>{user?.role || 'User'}</strong>
          </div>
          <button onClick={handleLogout} className="w-full btn-danger">
            Logout
          </button>
        </div>
      </aside>

      <main className="app-main">
        <div className="app-main-inner">{children}</div>
      </main>
    </div>
  );
};

export default Layout;
