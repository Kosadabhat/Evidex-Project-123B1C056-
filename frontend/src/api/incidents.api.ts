/**
 * Incident Response API - EVIDEX
 *
 * Handles incident lifecycle APIs:
 * - list/create incidents
 * - status transitions and assignment
 * - signed response timeline events
 * - evidence bundle export
 */

import axiosInstance from './axios';
import type {
  Incident,
  IncidentAssignment,
  IncidentBundle,
  IncidentDetail,
  IncidentEvent,
  IncidentSeverity,
  IncidentStatus,
} from '../types';

export interface IncidentListFilters {
  status_filter?: IncidentStatus;
  severity_filter?: IncidentSeverity;
  assigned_to?: string;
}

export interface IncidentCreateRequest {
  title: string;
  description: string;
  severity: IncidentSeverity;
  source_alert_id?: string;
}

export interface IncidentStatusUpdateRequest {
  status: IncidentStatus;
  note?: string;
}

export interface IncidentAssignmentRequest {
  assigned_to: string;
  note?: string;
}

export interface IncidentEventCreateRequest {
  event_type: string;
  notes?: string;
}

export const listIncidents = async (filters?: IncidentListFilters): Promise<Incident[]> => {
  const params = new URLSearchParams();

  if (filters?.status_filter) {
    params.append('status_filter', filters.status_filter);
  }
  if (filters?.severity_filter) {
    params.append('severity_filter', filters.severity_filter);
  }
  if (filters?.assigned_to) {
    params.append('assigned_to', filters.assigned_to);
  }

  const query = params.toString();
  const url = query ? `/incidents?${query}` : '/incidents';
  const response = await axiosInstance.get<Incident[]>(url);
  return response.data;
};

export const getIncidentDetail = async (incidentId: string): Promise<IncidentDetail> => {
  const response = await axiosInstance.get<IncidentDetail>(`/incidents/${incidentId}`);
  return response.data;
};

export const createIncident = async (payload: IncidentCreateRequest): Promise<Incident> => {
  const response = await axiosInstance.post<Incident>('/incidents', payload);
  return response.data;
};

export const createIncidentFromAlert = async (alertId: string): Promise<Incident> => {
  const response = await axiosInstance.post<Incident>(`/incidents/from-alert/${alertId}`);
  return response.data;
};

export const updateIncidentStatus = async (
  incidentId: string,
  payload: IncidentStatusUpdateRequest,
): Promise<Incident> => {
  const response = await axiosInstance.patch<Incident>(`/incidents/${incidentId}/status`, payload);
  return response.data;
};

export const assignIncident = async (
  incidentId: string,
  payload: IncidentAssignmentRequest,
): Promise<IncidentAssignment> => {
  const response = await axiosInstance.post<IncidentAssignment>(`/incidents/${incidentId}/assign`, payload);
  return response.data;
};

export const addIncidentEvent = async (
  incidentId: string,
  payload: IncidentEventCreateRequest,
): Promise<IncidentEvent> => {
  const response = await axiosInstance.post<IncidentEvent>(`/incidents/${incidentId}/events`, payload);
  return response.data;
};

export const exportIncidentBundle = async (incidentId: string): Promise<IncidentBundle> => {
  const response = await axiosInstance.get<IncidentBundle>(`/incidents/${incidentId}/bundle`);
  return response.data;
};
