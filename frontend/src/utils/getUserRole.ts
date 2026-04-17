/**
 * User Role Utility
 * 
 * Helper functions for extracting and working with user roles from JWT tokens
 */

import { jwtDecode } from 'jwt-decode';
import type { UserRole } from '../types';

/**
 * JWT payload structure from backend
 */
interface JWTPayload {
  sub: string;  // User ID
  role: string; // User role
  exp: number;  // Expiration timestamp
}

const normalizeRole = (role: string): UserRole | null => {
  const value = role.toLowerCase().replace(/\s+/g, '_');
  if (value === 'admin' || value === 'investigator' || value === 'auditor' || value === 'compliance_officer') {
    return value;
  }
  if (value === 'compliance-officer') {
    return 'compliance_officer';
  }
  return null;
};

/**
 * Get user role from JWT token in localStorage
 * 
 * @returns UserRole or null if no valid token
 */
export const getUserRole = (): UserRole | null => {
  const token = localStorage.getItem('token');
  
  if (!token) {
    return null;
  }
  
  try {
    const decoded = jwtDecode<JWTPayload>(token);
    return normalizeRole(decoded.role);
  } catch (error) {
    console.error('Failed to decode token:', error);
    return null;
  }
};

/**
 * Resolve dashboard route for a role
 */
export const getDashboardPathForRole = (role: UserRole | null): string => {
  if (role === 'admin') {
    return '/admin-dashboard';
  }
  if (role === 'investigator') {
    return '/investigator-dashboard';
  }
  if (role === 'auditor') {
    return '/auditor-dashboard';
  }
  if (role === 'compliance_officer') {
    return '/compliance-dashboard';
  }
  return '/dashboard';
};

/**
 * Get user ID from JWT token in localStorage
 * 
 * @returns User ID or null if no valid token
 */
export const getUserId = (): string | null => {
  const token = localStorage.getItem('token');
  
  if (!token) {
    return null;
  }
  
  try {
    const decoded = jwtDecode<JWTPayload>(token);
    return decoded.sub;
  } catch (error) {
    console.error('Failed to decode token:', error);
    return null;
  }
};

/**
 * Check if token is expired
 * 
 * @returns true if token is expired or invalid
 */
export const isTokenExpired = (): boolean => {
  const token = localStorage.getItem('token');
  
  if (!token) {
    return true;
  }
  
  try {
    const decoded = jwtDecode<JWTPayload>(token);
    const currentTime = Date.now() / 1000;
    return decoded.exp < currentTime;
  } catch {
    return true;
  }
};

/**
 * Check if user has specific role
 * 
 * @param requiredRole - Role to check
 * @returns true if user has the required role
 */
export const hasRole = (requiredRole: UserRole): boolean => {
  const userRole = getUserRole();
  return userRole === requiredRole;
};

/**
 * Check if user is admin
 * 
 * @returns true if user has admin role
 */
export const isAdmin = (): boolean => hasRole('admin');

/**
 * Check if user is investigator
 * 
 * @returns true if user has investigator role
 */
export const isInvestigator = (): boolean => hasRole('investigator');

/**
 * Check if user is auditor
 * 
 * @returns true if user has auditor role
 */
export const isAuditor = (): boolean => hasRole('auditor');

/**
 * Check if user is compliance officer
 *
 * @returns true if user has compliance officer role
 */
export const isComplianceOfficer = (): boolean => hasRole('compliance_officer');
