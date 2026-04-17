/**
 * Cases API - EVIDEX
 * 
 * Handles case management API calls
 */

import axiosInstance from './axios';
import type { Case as CaseType } from '../types';

/**
 * Case create request
 */
export interface CaseCreateRequest {
  title: string;
  description: string;
}

/**
 * Case assignment request
 */
export interface CaseAssignRequest {
  investigator_id: string;
}

/**
 * Case assignment response
 */
export interface CaseAssignmentResponse {
  id: string;
  case_id: string;
  investigator_id: string;
  assigned_at: string;
}

/**
 * Case evidence assignment request
 */
export interface CaseEvidenceRequest {
  evidence_id: string;
}

export interface CaseStatusUpdateResponse {
  id: string;
  status: 'OPEN' | 'CLOSED' | 'ARCHIVED';
  updated_at: string;
  message: string;
}

export interface CaseTimelineEvent {
  event_type: string;
  timestamp: string;
  actor_id?: string;
  reference_id?: string;
  details?: string;
}

export interface CaseTimelineResponse {
  case_id: string;
  total_events: number;
  events: CaseTimelineEvent[];
}

export interface CaseDetailResponse extends CaseType {
  assigned_investigators: string[];
  linked_evidence_ids: string[];
}

export interface CaseNote {
  id: string;
  case_id: string;
  author_id: string;
  note: string;
  note_type: 'GENERAL' | 'FINDING' | 'ACTION' | 'LEGAL';
  signature: string;
  signature_key_id: string;
  signature_valid: boolean;
  created_at: string;
}

export interface CaseComment {
  id: string;
  case_id: string;
  author_id: string;
  comment: string;
  signature: string;
  signature_key_id: string;
  signature_valid: boolean;
  created_at: string;
}

export interface CaseTask {
  id: string;
  case_id: string;
  created_by: string;
  assigned_to?: string;
  title: string;
  description?: string;
  status: 'OPEN' | 'IN_PROGRESS' | 'BLOCKED' | 'DONE';
  due_at?: string;
  created_at: string;
  completed_at?: string;
}

/**
 * Get all cases
 * 
 * @returns List of all cases
 */
export const listCases = async (): Promise<CaseType[]> => {
  const response = await axiosInstance.get<CaseType[]>('/cases');
  return response.data;
};

/**
 * Get case by ID
 * 
 * @param caseId - Case UUID
 * @returns Case details including investigators and linked evidence
 */
export const getCase = async (caseId: string): Promise<CaseDetailResponse> => {
  const response = await axiosInstance.get<CaseDetailResponse>(`/cases/${caseId}`);
  return response.data;
};

/**
 * Create new case
 * 
 * @param caseData - Case creation data
 * @returns Created case
 */
export const createCase = async (caseData: CaseCreateRequest): Promise<CaseType> => {
  const response = await axiosInstance.post<CaseType>('/cases', caseData);
  return response.data;
};

/**
 * Assign investigator to case
 * 
 * @param caseId - Case UUID
 * @param investigatorId - Investigator user UUID
 * @returns Assignment confirmation
 */
export const assignInvestigator = async (
  caseId: string,
  investigatorId: string
): Promise<CaseAssignmentResponse> => {
  const response = await axiosInstance.post<CaseAssignmentResponse>(
    `/cases/${caseId}/assign`,
    { investigator_id: investigatorId }
  );
  return response.data;
};

/**
 * Link evidence to case
 * 
 * @param caseId - Case UUID
 * @param evidenceId - Evidence UUID
 * @returns Success response
 */
export const linkEvidenceToCase = async (
  caseId: string,
  evidenceId: string
): Promise<void> => {
  await axiosInstance.post(`/cases/${caseId}/evidence/${evidenceId}`);
};

export const closeCase = async (caseId: string): Promise<CaseStatusUpdateResponse> => {
  const response = await axiosInstance.post<CaseStatusUpdateResponse>(`/cases/${caseId}/close`);
  return response.data;
};

export const archiveCase = async (caseId: string): Promise<CaseStatusUpdateResponse> => {
  const response = await axiosInstance.post<CaseStatusUpdateResponse>(`/cases/${caseId}/archive`);
  return response.data;
};

export const getCaseTimeline = async (caseId: string): Promise<CaseTimelineResponse> => {
  const response = await axiosInstance.get<CaseTimelineResponse>(`/cases/${caseId}/timeline`);
  return response.data;
};

export const listCaseNotes = async (caseId: string): Promise<CaseNote[]> => {
  const response = await axiosInstance.get<CaseNote[]>(`/cases/${caseId}/notes`);
  return response.data;
};

export const createCaseNote = async (
  caseId: string,
  note: string,
  noteType: 'GENERAL' | 'FINDING' | 'ACTION' | 'LEGAL' = 'GENERAL'
): Promise<CaseNote> => {
  const response = await axiosInstance.post<CaseNote>(`/cases/${caseId}/notes`, {
    note,
    note_type: noteType,
  });
  return response.data;
};

export const listCaseComments = async (caseId: string): Promise<CaseComment[]> => {
  const response = await axiosInstance.get<CaseComment[]>(`/cases/${caseId}/comments`);
  return response.data;
};

export const createCaseComment = async (caseId: string, comment: string): Promise<CaseComment> => {
  const response = await axiosInstance.post<CaseComment>(`/cases/${caseId}/comments`, { comment });
  return response.data;
};

export const listCaseTasks = async (caseId: string): Promise<CaseTask[]> => {
  const response = await axiosInstance.get<CaseTask[]>(`/cases/${caseId}/tasks`);
  return response.data;
};

export const createCaseTask = async (
  caseId: string,
  payload: { title: string; description?: string; assigned_to?: string; due_at?: string }
): Promise<CaseTask> => {
  const response = await axiosInstance.post<CaseTask>(`/cases/${caseId}/tasks`, payload);
  return response.data;
};

export const updateCaseTask = async (
  caseId: string,
  taskId: string,
  payload: { status: 'OPEN' | 'IN_PROGRESS' | 'BLOCKED' | 'DONE'; note?: string }
): Promise<CaseTask> => {
  const response = await axiosInstance.patch<CaseTask>(`/cases/${caseId}/tasks/${taskId}`, payload);
  return response.data;
};
