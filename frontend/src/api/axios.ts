/**
 * Centralized Axios HTTP Client for EVIDEX
 * 
 * Features:
 * - Base URL configuration for FastAPI backend
 * - Automatic JWT token attachment from localStorage
 * - Request/response interceptors for authentication
 */

import axios from 'axios';

// Base URL for the FastAPI backend
const BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8010';

// Create axios instance with default configuration
const axiosInstance = axios.create({
  baseURL: BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 10000, // 10 second timeout
});

/**
 * Request Interceptor
 * 
 * Automatically attaches JWT token from localStorage to all requests
 * if the token exists. The backend expects: Authorization: Bearer <token>
 */
axiosInstance.interceptors.request.use(
  (config) => {
    // Retrieve JWT token from localStorage
    const token = localStorage.getItem('token');
    
    // If token exists, add it to Authorization header
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    
    return config;
  },
  (error) => {
    // Handle request errors
    return Promise.reject(error);
  }
);

/**
 * Response Interceptor (Optional)
 * 
 * Handle common response scenarios:
 * - 401 Unauthorized: Clear token and redirect to login
 * - Other errors: Pass through for component handling
 */
axiosInstance.interceptors.response.use(
  (response) => {
    // Return successful responses as-is
    return response;
  },
  async (error) => {
    const originalRequest = error.config as { _retry?: boolean; headers?: Record<string, string> };

    // Handle 401 Unauthorized responses
    if (error.response && error.response.status === 401 && !originalRequest?._retry) {
      const refreshToken = localStorage.getItem('refresh_token');
      if (!refreshToken) {
        localStorage.removeItem('token');
        localStorage.removeItem('refresh_token');
        return Promise.reject(error);
      }

      try {
        if (originalRequest) {
          originalRequest._retry = true;
        }

        const refreshResponse = await axios.post<{ access_token: string; refresh_token: string }>(
          `${BASE_URL}/auth/refresh`,
          { refresh_token: refreshToken },
          {
            headers: {
              'Content-Type': 'application/json',
            },
            timeout: 10000,
          }
        );

        localStorage.setItem('token', refreshResponse.data.access_token);
        localStorage.setItem('refresh_token', refreshResponse.data.refresh_token);

        if (originalRequest) {
          originalRequest.headers = originalRequest.headers || {};
          originalRequest.headers.Authorization = `Bearer ${refreshResponse.data.access_token}`;
          return axiosInstance(originalRequest);
        }
      } catch (refreshError) {
        localStorage.removeItem('token');
        localStorage.removeItem('refresh_token');
        console.warn('Unauthorized access - refresh token invalid or expired');
        return Promise.reject(refreshError);
      }
    }

    // Pass error to component for handling
    return Promise.reject(error);
  }
);

// Export configured axios instance
export default axiosInstance;
