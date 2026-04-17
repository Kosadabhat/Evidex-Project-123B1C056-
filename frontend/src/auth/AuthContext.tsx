/**
 * Authentication Context for EVIDEX
 * 
 * Provides authentication state management across the application:
 * - JWT token storage in localStorage
 * - User authentication state
 * - Login/logout functionality
 * - User info extraction from JWT
 */

import React, { useState } from 'react';
import type { ReactNode } from 'react';
import { jwtDecode } from 'jwt-decode';
import { AuthContext } from './auth-context';
import type { User } from './auth-context';

/**
 * Decoded JWT payload structure from backend
 */
interface JWTPayload {
  sub: string;       // User ID
  role: string;      // User role
  exp: number;       // Expiration timestamp
}

/**
 * AuthProvider Props
 */
interface AuthProviderProps {
  children: ReactNode;
}

/**
 * AuthProvider Component
 * 
 * Wraps the application to provide authentication state to all components.
 * Automatically loads token from localStorage on mount and validates it.
 */
export const AuthProvider: React.FC<AuthProviderProps> = ({ children }) => {
  /**
   * Helper function to decode JWT token
   */
  const decodeTokenHelper = (token: string): User | null => {
    try {
      const decoded = jwtDecode<JWTPayload>(token);
      
      // Check if token is expired
      const currentTime = Date.now() / 1000;
      if (decoded.exp < currentTime) {
        console.warn('Token is expired');
        return null;
      }

      // Extract user info from JWT payload
      return {
        id: decoded.sub,
        role: decoded.role,
      };
    } catch (error) {
      console.error('Failed to decode token:', error);
      return null;
    }
  };

  /**
   * Initialize state with lazy initialization from localStorage
   */
  const initializeAuth = () => {
    const storedToken = localStorage.getItem('token');
    const storedRefreshToken = localStorage.getItem('refresh_token');
    
    if (storedToken) {
      // Decode and validate token
      const userData = decodeTokenHelper(storedToken);
      
      if (userData) {
        // Token is valid
        console.log('Authentication restored from localStorage');
        return {
          token: storedToken,
          refreshToken: storedRefreshToken,
          user: userData,
          isAuthenticated: true,
        };
      } else {
        // Token is invalid or expired, clear it
        localStorage.removeItem('token');
        console.log('Stored token is invalid or expired');
      }
    }
    
    // No valid token found
    return {
      token: null,
      refreshToken: null,
      user: null,
      isAuthenticated: false,
    };
  };

  const [authState, setAuthState] = useState(initializeAuth);
  const { token, refreshToken, user, isAuthenticated } = authState;

  /**
   * Check if current token is expired
   */
  const isTokenExpired = (): boolean => {
    if (!token) return true;

    try {
      const decoded = jwtDecode<JWTPayload>(token);
      const currentTime = Date.now() / 1000;
      return decoded.exp < currentTime;
    } catch {
      return true;
    }
  };

  /**
   * Login function - stores token and extracts user info
   */
  const login = (newToken: string, newRefreshToken: string) => {
    // Decode and validate token
    const userData = decodeTokenHelper(newToken);
    
    if (userData) {
      // Store token in localStorage
      localStorage.setItem('token', newToken);
      localStorage.setItem('refresh_token', newRefreshToken);
      
      // Update state
      setAuthState({
        token: newToken,
        refreshToken: newRefreshToken,
        user: userData,
        isAuthenticated: true,
      });
      
      console.log('User logged in:', userData.role);
    } else {
      console.error('Invalid or expired token');
    }
  };

  /**
   * Logout function - clears token and user state
   */
  const logout = () => {
    // Remove token from localStorage
    localStorage.removeItem('token');
    localStorage.removeItem('refresh_token');
    
    // Clear state
    setAuthState({
      token: null,
      refreshToken: null,
      user: null,
      isAuthenticated: false,
    });
    
    console.log('User logged out');
  };

  /**
   * Context value to be provided to consumers
   */
  const value = {
    user,
    token,
    refreshToken,
    isAuthenticated,
    login,
    logout,
    isTokenExpired,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

