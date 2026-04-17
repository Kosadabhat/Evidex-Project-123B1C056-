/**
 * Alerts API - EVIDEX
 * 
 * Handles security alerts API calls
 */

import axiosInstance from './axios';
import type { Alert, AlertIncidentLink, AlertSeverity } from '../types';

/**
 * Alert filter parameters
 */
export interface AlertFilters {
  severity?: AlertSeverity;
  alert_type?: string;
  resolved?: boolean;
}

/**
 * Alert resolve request
 */
export interface AlertResolveRequest {
  notes?: string;
}

export interface AlertRule {
  id: string;
  name: string;
  description?: string;
  alert_type?: string;
  severity?: string;
  keyword?: string;
  min_occurrences: number;
  window_minutes: number;
  escalate_severity: string;
  enabled: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface AlertRuleCreateRequest {
  name: string;
  description?: string;
  alert_type?: string;
  severity?: string;
  keyword?: string;
  min_occurrences: number;
  window_minutes: number;
  escalate_severity: AlertSeverity;
  enabled: boolean;
}

export interface AlertRuleUpdateRequest {
  description?: string;
  alert_type?: string;
  severity?: string;
  keyword?: string;
  min_occurrences?: number;
  window_minutes?: number;
  escalate_severity?: AlertSeverity;
  enabled?: boolean;
}

export interface AlertIncidentLinkRequest {
  incident_reference: string;
  incident_status: string;
  notes?: string;
}

export interface AlertAnalyticsPoint {
  day: string;
  created: number;
  resolved: number;
}

export interface AlertAnalyticsResponse {
  days: number;
  total_alerts: number;
  open_alerts: number;
  resolved_alerts: number;
  avg_resolution_hours?: number;
  by_severity: Record<string, number>;
  by_type: Record<string, number>;
  top_types: string[];
  timeline: AlertAnalyticsPoint[];
}

/**
 * Get all security alerts
 * 
 * @param filters - Optional filters for severity, type, and resolution status
 * @returns List of security alerts
 */
export const listAlerts = async (filters?: AlertFilters): Promise<Alert[]> => {
  const params = new URLSearchParams();
  
  if (filters?.severity) {
    params.append('severity', filters.severity);
  }
  
  if (filters?.alert_type) {
    params.append('alert_type', filters.alert_type);
  }
  
  if (filters?.resolved !== undefined) {
    params.append('resolved', String(filters.resolved));
  }
  
  const queryString = params.toString();
  const url = queryString ? `/alerts?${queryString}` : '/alerts';
  
  const response = await axiosInstance.get<Alert[]>(url);
  return response.data;
};

/**
 * Get alert by ID
 * 
 * @param alertId - Alert UUID
 * @returns Alert details
 */
export const getAlert = async (alertId: string): Promise<Alert> => {
  const response = await axiosInstance.get<Alert>(`/alerts/${alertId}`);
  return response.data;
};

/**
 * Resolve security alert
 * 
 * @param alertId - Alert UUID
 * @param notes - Optional resolution notes
 * @returns Resolved alert
 */
export const resolveAlert = async (
  alertId: string,
  notes?: string
): Promise<Alert> => {
  const response = await axiosInstance.post<Alert>(
    `/alerts/${alertId}/resolve`,
    { notes }
  );
  return response.data;
};

export const getAlertAnalytics = async (days = 30): Promise<AlertAnalyticsResponse> => {
  const response = await axiosInstance.get<AlertAnalyticsResponse>(`/alerts/analytics?days=${days}`);
  return response.data;
};

export const listAlertRules = async (enabled?: boolean): Promise<AlertRule[]> => {
  const suffix = enabled === undefined ? '' : `?enabled=${enabled}`;
  const response = await axiosInstance.get<AlertRule[]>(`/alerts/rules${suffix}`);
  return response.data;
};

export const createAlertRule = async (payload: AlertRuleCreateRequest): Promise<AlertRule> => {
  const response = await axiosInstance.post<AlertRule>('/alerts/rules', payload);
  return response.data;
};

export const updateAlertRule = async (
  ruleId: string,
  payload: AlertRuleUpdateRequest
): Promise<AlertRule> => {
  const response = await axiosInstance.patch<AlertRule>(`/alerts/rules/${ruleId}`, payload);
  return response.data;
};

export const linkAlertToIncident = async (
  alertId: string,
  payload: AlertIncidentLinkRequest
): Promise<AlertIncidentLink> => {
  const response = await axiosInstance.post<AlertIncidentLink>(`/alerts/${alertId}/link-incident`, payload);
  return response.data;
};

/**
 * Get unresolved alerts count
 * 
 * @returns Count of pending alerts
 */
export const getUnresolvedCount = async (): Promise<number> => {
  const alerts = await listAlerts({ resolved: false });
  return alerts.length;
};

/**
 * Get critical alerts count
 * 
 * @returns Count of critical severity alerts
 */
export const getCriticalCount = async (): Promise<number> => {
  const alerts = await listAlerts({ severity: 'CRITICAL', resolved: false });
  return alerts.length;
};
