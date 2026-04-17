import { createContext } from 'react';

/**
 * User interface matching backend JWT payload.
 */
export interface User {
  id: string;
  role: string;
  username?: string;
  email?: string;
}

/**
 * Authentication context value interface.
 */
export interface AuthContextType {
  user: User | null;
  token: string | null;
  refreshToken: string | null;
  isAuthenticated: boolean;
  login: (token: string, refreshToken: string) => void;
  logout: () => void;
  isTokenExpired: () => boolean;
}

/**
 * React context used by AuthProvider and useAuth hook.
 */
export const AuthContext = createContext<AuthContextType | undefined>(undefined);
