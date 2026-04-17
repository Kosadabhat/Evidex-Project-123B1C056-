/**
 * Authentication API - EVIDEX
 * 
 * Handles authentication-related API calls:
 * - Login with username/password
 * - Get current user profile
 * - User registration
 */

import axiosInstance from './axios';

/**
 * Login response interface matching backend TokenResponse
 */
interface LoginResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
}

export interface AuthTokenPair {
  access_token: string;
  refresh_token: string;
  token_type: string;
}

export interface MfaStatusResponse {
  configured: boolean;
  enabled: boolean;
}

export interface MfaSetupResponse {
  secret: string;
  provisioning_uri: string;
  enabled: boolean;
}

export interface MfaBackupCodesResponse {
  codes: string[];
  count: number;
}

export interface AdminMfaRecoveryResponse {
  target_user_id: string;
  mfa_was_enabled: boolean;
  backup_codes_cleared: number;
  sessions_revoked: boolean;
  reason: string;
}

export interface ChangePasswordRequest {
  current_password: string;
  new_password: string;
  confirm_password: string;
}

export interface ChangePasswordResponse {
  message: string;
  rotation_window_days: number;
}

export interface AdminUserRecord {
  id: string;
  username: string;
  email: string;
  role: string;
  created_at: string;
}

/**
 * User profile response interface
 */
interface UserProfile {
  id: string;
  username: string;
  email: string;
  role: string;
  is_active: boolean;
  created_at: string;
}

/**
 * Login user with username and password
 * 
 * @param username - User's username
 * @param password - User's password
 * @returns JWT access token
 */
export const login = async (
  username: string,
  password: string,
  mfaCode?: string
): Promise<AuthTokenPair> => {
  const response = await axiosInstance.post<LoginResponse>('/auth/login', {
    username,
    password,
    ...(mfaCode ? { mfa_code: mfaCode } : {}),
  });

  return response.data;
};

export const refreshAccessToken = async (refreshToken: string): Promise<AuthTokenPair> => {
  const response = await axiosInstance.post<LoginResponse>('/auth/refresh', {
    refresh_token: refreshToken,
  });
  return response.data;
};

/**
 * Get current user profile
 * Requires valid JWT token in localStorage
 * 
 * @returns Current user profile data
 */
export const getCurrentUser = async (): Promise<UserProfile> => {
  const response = await axiosInstance.get<UserProfile>('/users/me');
  return response.data;
};

/**
 * Register new user (public endpoint)
 * 
 * @param userData - User registration data
 * @returns Created user profile
 */
export const register = async (userData: {
  username: string;
  email: string;
  password: string;
  role: string;
}): Promise<UserProfile> => {
  const response = await axiosInstance.post<UserProfile>('/users/register', userData);
  return response.data;
};

export const getMfaStatus = async (): Promise<MfaStatusResponse> => {
  const response = await axiosInstance.get<MfaStatusResponse>('/auth/mfa/status');
  return response.data;
};

export const setupMfa = async (forceRotate = false): Promise<MfaSetupResponse> => {
  const response = await axiosInstance.post<MfaSetupResponse>(`/auth/mfa/setup?force_rotate=${forceRotate}`);
  return response.data;
};

export const enableMfa = async (code: string): Promise<MfaStatusResponse> => {
  const response = await axiosInstance.post<MfaStatusResponse>('/auth/mfa/enable', { code });
  return response.data;
};

export const verifyMfa = async (code: string): Promise<MfaStatusResponse> => {
  const response = await axiosInstance.post<MfaStatusResponse>('/auth/mfa/verify', { code });
  return response.data;
};

export const disableMfa = async (code: string): Promise<MfaStatusResponse> => {
  const response = await axiosInstance.post<MfaStatusResponse>('/auth/mfa/disable', { code });
  return response.data;
};

export const logoutSession = async (): Promise<void> => {
  await axiosInstance.post('/auth/logout', {
    refresh_token: localStorage.getItem('refresh_token') || undefined,
  });
};

export const logoutAllSessions = async (): Promise<void> => {
  await axiosInstance.post('/auth/logout-all', {
    refresh_token: localStorage.getItem('refresh_token') || undefined,
  });
};

export const generateMfaBackupCodes = async (code: string): Promise<MfaBackupCodesResponse> => {
  const response = await axiosInstance.post<MfaBackupCodesResponse>('/auth/mfa/backup-codes/generate', { code });
  return response.data;
};

export const getAllUsers = async (): Promise<AdminUserRecord[]> => {
  const response = await axiosInstance.get<AdminUserRecord[]>('/users/all');
  return response.data;
};

export const adminRecoverUserMfa = async (
  targetUserId: string,
  reason: string,
  revokeAllSessions = true
): Promise<AdminMfaRecoveryResponse> => {
  const response = await axiosInstance.post<AdminMfaRecoveryResponse>(
    `/auth/mfa/admin-recover/${targetUserId}`,
    {
      reason,
      revoke_all_sessions: revokeAllSessions,
    }
  );
  return response.data;
};

export const changePassword = async (
  payload: ChangePasswordRequest
): Promise<ChangePasswordResponse> => {
  const response = await axiosInstance.post<ChangePasswordResponse>('/auth/password/change', payload);
  return response.data;
};
