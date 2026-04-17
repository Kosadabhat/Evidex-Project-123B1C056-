/**
 * Authentication Page - EVIDEX
 *
 * Combined login/signup page.
 */

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import type { FormEvent } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { jwtDecode } from 'jwt-decode';
import { useAuth } from '../auth/useAuth';
import { login as loginAPI, register as registerAPI } from '../api/auth.api';
import { getDashboardPathForRole, getUserRole } from '../utils/getUserRole';
import type { UserRole } from '../types';

type Mode = 'login' | 'signup';
type SignupRole = 'investigator' | 'auditor' | 'compliance_officer' | 'admin';

interface TokenPayload {
  role?: string;
}

const Login: React.FC = () => {
  const navigate = useNavigate();
  const location = useLocation();
  const { login, isAuthenticated } = useAuth();

  const mode: Mode = useMemo(() => (location.pathname === '/signup' ? 'signup' : 'login'), [location.pathname]);
  const loginPortalRole = useMemo<UserRole | null>(() => {
    if (location.pathname === '/login/admin') {
      return 'admin';
    }
    if (location.pathname === '/login/investigator') {
      return 'investigator';
    }
    if (location.pathname === '/login/auditor') {
      return 'auditor';
    }
    if (location.pathname === '/login/compliance') {
      return 'compliance_officer';
    }
    return null;
  }, [location.pathname]);

  const [loginUsername, setLoginUsername] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [loginMfaCode, setLoginMfaCode] = useState('');
  const [requiresMfa, setRequiresMfa] = useState(false);

  const [signupUsername, setSignupUsername] = useState('');
  const [signupEmail, setSignupEmail] = useState('');
  const [signupPassword, setSignupPassword] = useState('');
  const [signupConfirmPassword, setSignupConfirmPassword] = useState('');
  const [signupRole, setSignupRole] = useState<SignupRole>('investigator');

  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const decodeRoleFromToken = (token: string): UserRole | null => {
    try {
      const decoded = jwtDecode<TokenPayload>(token);
      const role = decoded.role?.toLowerCase();
      if (role === 'admin' || role === 'investigator' || role === 'auditor' || role === 'compliance_officer') {
        return role;
      }
      return null;
    } catch {
      return null;
    }
  };

  const navigateByRole = useCallback((role: UserRole | null = getUserRole()) => {
    navigate(getDashboardPathForRole(role));
  }, [navigate]);

  useEffect(() => {
    if (isAuthenticated) {
      navigateByRole();
    }
  }, [isAuthenticated, navigateByRole]);

  const parseBackendError = (err: unknown, fallback: string): string => {
    const errorObj = err as {
      response?: { status?: number; data?: { detail?: unknown } };
      request?: unknown;
    };

    if (errorObj.response) {
      const detail = errorObj.response.data?.detail;
      if (typeof detail === 'string') {
        return detail;
      }
      if (Array.isArray(detail) && detail.length > 0) {
        const first = detail[0] as { msg?: string };
        return first.msg || fallback;
      }
      return fallback;
    }

    if (errorObj.request) {
      return 'Cannot connect to server. Please check your connection.';
    }

    return fallback;
  };

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);

    if (!loginUsername || !loginPassword) {
      setError('Please enter both username and password.');
      return;
    }
    if (loginUsername.length < 3) {
      setError('Username must be at least 3 characters.');
      return;
    }
    if (loginPassword.length < 8) {
      setError('Password must be at least 8 characters.');
      return;
    }
    if (requiresMfa && !loginMfaCode.trim()) {
      setError('Enter your authenticator code to continue.');
      return;
    }

    setIsLoading(true);
    try {
      const tokenPair = await loginAPI(loginUsername, loginPassword, loginMfaCode.trim() || undefined);
      const role = decodeRoleFromToken(tokenPair.access_token);

      if (loginPortalRole && role !== loginPortalRole) {
        setError(`This is the ${loginPortalRole} portal. Your account role is ${role ?? 'unknown'}.`);
        return;
      }

      login(tokenPair.access_token, tokenPair.refresh_token);
      navigateByRole(role);
    } catch (err: unknown) {
      const parsedError = parseBackendError(err, 'Login failed. Please try again.');
      if (parsedError === 'MFA code required' || parsedError === 'Invalid MFA code') {
        setRequiresMfa(true);
      }
      setError(parsedError);
    } finally {
      setIsLoading(false);
    }
  };

  const handleSignup = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);

    if (!signupUsername || !signupEmail || !signupPassword || !signupConfirmPassword) {
      setError('Please fill in all signup fields.');
      return;
    }
    if (signupUsername.length < 3) {
      setError('Username must be at least 3 characters.');
      return;
    }
    if (signupPassword.length < 12) {
      setError('Password must be at least 12 characters.');
      return;
    }
    if (signupPassword !== signupConfirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setIsLoading(true);
    try {
      await registerAPI({
        username: signupUsername.trim(),
        email: signupEmail.trim(),
        password: signupPassword,
        role: signupRole,
      });

      setSuccess('Account created successfully. You can now log in.');
      setLoginUsername(signupUsername.trim());
      setLoginPassword('');
      navigate('/login');
    } catch (err: unknown) {
      setError(parseBackendError(err, 'Signup failed. Please try again.'));
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="auth-shell">
      <div className="auth-card">
        <h1 className="auth-brand">EVIDEX</h1>
        <p className="auth-subtitle">
          Digital Evidence Management System
        </p>

        {mode === 'login' && (
          <div className="auth-portal-grid">
            <Link
              to="/login/investigator"
              className={loginPortalRole === 'investigator' ? 'auth-portal-chip auth-portal-chip-active' : 'auth-portal-chip'}
            >
              Investigator Login
            </Link>
            <Link
              to="/login/auditor"
              className={loginPortalRole === 'auditor' ? 'auth-portal-chip auth-portal-chip-active' : 'auth-portal-chip'}
            >
              Auditor Login
            </Link>
            <Link
              to="/login/admin"
              className={loginPortalRole === 'admin' ? 'auth-portal-chip auth-portal-chip-active' : 'auth-portal-chip'}
            >
              Admin Login
            </Link>
            <Link
              to="/login/compliance"
              className={loginPortalRole === 'compliance_officer' ? 'auth-portal-chip auth-portal-chip-active' : 'auth-portal-chip'}
            >
              Compliance Login
            </Link>
          </div>
        )}

        <div className="auth-mode-switch">
          <Link
            to="/login"
            className={mode === 'login'
              ? 'auth-mode-link auth-mode-link-active'
              : 'auth-mode-link'
            }
          >
            Login
          </Link>
          <Link
            to="/signup"
            className={mode === 'signup'
              ? 'auth-mode-link auth-mode-link-active'
              : 'auth-mode-link'
            }
          >
            Sign Up
          </Link>
        </div>

        {error && <div className="alert-error mb-4">{error}</div>}
        {success && <div className="alert-success mb-4">{success}</div>}

        {mode === 'login' ? (
          <form onSubmit={handleLogin} className="flex flex-col gap-4">
            <div className="flex flex-col gap-2">
              <label className="text-gray-300 text-sm font-semibold" htmlFor="login-username">Username</label>
              <input
                id="login-username"
                type="text"
                value={loginUsername}
                onChange={(e) => setLoginUsername(e.target.value)}
                placeholder="Enter username"
                disabled={isLoading}
                autoComplete="username"
                className="input-field"
              />
            </div>
            <div className="flex flex-col gap-2">
              <label className="text-gray-300 text-sm font-semibold" htmlFor="login-password">Password</label>
              <input
                id="login-password"
                type="password"
                value={loginPassword}
                onChange={(e) => setLoginPassword(e.target.value)}
                placeholder="Enter password"
                disabled={isLoading}
                autoComplete="current-password"
                className="input-field"
              />
            </div>
            {requiresMfa && (
              <div className="flex flex-col gap-2">
                <label className="text-gray-300 text-sm font-semibold" htmlFor="login-mfa">Authenticator Code</label>
                <input
                  id="login-mfa"
                  type="text"
                  value={loginMfaCode}
                  onChange={(e) => setLoginMfaCode(e.target.value)}
                  placeholder="Authenticator or backup code"
                  disabled={isLoading}
                  autoComplete="one-time-code"
                  className="input-field"
                />
              </div>
            )}
            <button type="submit" disabled={isLoading} className={`mt-2 btn-primary ${isLoading ? 'btn-disabled' : ''}`}>
              {isLoading ? 'Logging in...' : 'Login'}
            </button>
          </form>
        ) : (
          <form onSubmit={handleSignup} className="flex flex-col gap-4">
            <div className="flex flex-col gap-2">
              <label className="text-gray-300 text-sm font-semibold" htmlFor="signup-username">Username</label>
              <input
                id="signup-username"
                type="text"
                value={signupUsername}
                onChange={(e) => setSignupUsername(e.target.value)}
                placeholder="Choose a username"
                disabled={isLoading}
                autoComplete="username"
                className="input-field"
              />
            </div>
            <div className="flex flex-col gap-2">
              <label className="text-gray-300 text-sm font-semibold" htmlFor="signup-email">Email</label>
              <input
                id="signup-email"
                type="email"
                value={signupEmail}
                onChange={(e) => setSignupEmail(e.target.value)}
                placeholder="you@example.com"
                disabled={isLoading}
                autoComplete="email"
                className="input-field"
              />
            </div>
            <div className="flex flex-col gap-2">
              <label className="text-gray-300 text-sm font-semibold" htmlFor="signup-role">Role</label>
              <select
                id="signup-role"
                value={signupRole}
                onChange={(e) => setSignupRole(e.target.value as SignupRole)}
                disabled={isLoading}
                className="input-field"
              >
                <option value="investigator">Investigator</option>
                <option value="auditor">Auditor</option>
                <option value="compliance_officer">Compliance Officer</option>
                <option value="admin">Admin</option>
              </select>
            </div>
            <div className="flex flex-col gap-2">
              <label className="text-gray-300 text-sm font-semibold" htmlFor="signup-password">Password</label>
              <input
                id="signup-password"
                type="password"
                value={signupPassword}
                onChange={(e) => setSignupPassword(e.target.value)}
                  placeholder="At least 12 characters"
                disabled={isLoading}
                autoComplete="new-password"
                className="input-field"
              />
            </div>
            <div className="flex flex-col gap-2">
              <label className="text-gray-300 text-sm font-semibold" htmlFor="signup-confirm">Confirm Password</label>
              <input
                id="signup-confirm"
                type="password"
                value={signupConfirmPassword}
                onChange={(e) => setSignupConfirmPassword(e.target.value)}
                placeholder="Re-enter password"
                disabled={isLoading}
                autoComplete="new-password"
                className="input-field"
              />
            </div>
            <button type="submit" disabled={isLoading} className={`mt-2 btn-primary ${isLoading ? 'btn-disabled' : ''}`}>
              {isLoading ? 'Creating account...' : 'Create Account'}
            </button>
          </form>
        )}

        <p className="mt-6 mb-0 text-xs text-gray-500 text-center">Use your account role to access investigator, auditor, compliance, or admin dashboards.</p>
      </div>
    </div>
  );
};

export default Login;
