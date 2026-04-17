/**
 * Protected Route Component
 * 
 * Wrapper component that protects routes requiring authentication.
 * Redirects unauthenticated users to login page.
 */

import React from 'react';
import { Navigate } from 'react-router-dom';
import { useAuth } from '../auth/useAuth';
import type { UserRole } from '../types';
import { getDashboardPathForRole } from '../utils/getUserRole';

interface ProtectedRouteProps {
  children: React.ReactNode;
  allowedRoles?: UserRole[];
}

const ProtectedRoute: React.FC<ProtectedRouteProps> = ({ children, allowedRoles }) => {
  const { isAuthenticated, user } = useAuth();
  
  if (!isAuthenticated) {
    // Redirect to login if not authenticated
    return <Navigate to="/login" replace />;
  }

  if (allowedRoles && allowedRoles.length > 0) {
    const role = user?.role as UserRole | undefined;
    if (!role || !allowedRoles.includes(role)) {
      return <Navigate to={getDashboardPathForRole(role ?? null)} replace />;
    }
  }
  
  // Render children if authenticated
  return <>{children}</>;
};

export default ProtectedRoute;
