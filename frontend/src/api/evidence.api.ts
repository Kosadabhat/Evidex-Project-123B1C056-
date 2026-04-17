/**
 * Evidence API - EVIDEX
 * 
 * Handles evidence-related API calls:
 * - Upload evidence files
 * - List all evidence
 * - Get evidence metadata
 * - Verify evidence integrity
 */

import axiosInstance from './axios';

/**
 * Evidence response interface
 */
export interface Evidence {
  id: string;
  filename: string;
  file_type: string;
  file_size: number;
  sha256_hash: string;
  encrypted: boolean;
  uploaded_by: string;
  created_at: string;
  storage_path: string;
}

/**
 * Evidence upload response interface
 */
export interface EvidenceUploadResponse {
  id: string | null;
  filename: string;
  file_type: string;
  file_size: number;
  sha256_hash: string;
  encrypted: boolean;
  uploaded_by: string | null;
  created_at: string;
  status?: string;
  quarantined?: boolean;
  quarantine_id?: string;
  quarantine_reason?: string;
  quarantine_severity?: string;
}

/**
 * Integrity verification response interface
 */
export interface IntegrityVerificationResponse {
  evidence_id: string;
  original_hash: string | null;
  computed_hash: string | null;
  integrity_status: 'VALID' | 'COMPROMISED' | 'FILE_MISSING' | 'DECRYPTION_FAILED';
  verification_timestamp: string;
  file_size: number | null;
  error: string | null;
}

/**
 * Upload evidence file
 * 
 * @param file - File to upload
 * @returns Evidence upload response with metadata
 */
export const uploadEvidence = async (file: File): Promise<EvidenceUploadResponse> => {
  const formData = new FormData();
  formData.append('file', file);
  
  const response = await axiosInstance.post<EvidenceUploadResponse>(
    '/evidence/upload',
    formData,
    {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
    }
  );
  
  return response.data;
};

/**
 * Get all evidence
 * 
 * @returns List of all evidence entries
 */
export const listEvidence = async (): Promise<Evidence[]> => {
  const response = await axiosInstance.get<Evidence[]>('/evidence/');
  return response.data;
};

/**
 * Get evidence metadata by ID
 * 
 * @param evidenceId - Evidence UUID
 * @returns Evidence metadata
 */
export const getEvidence = async (evidenceId: string): Promise<Evidence> => {
  const response = await axiosInstance.get<Evidence>(`/evidence/${evidenceId}`);
  return response.data;
};

/**
 * Verify evidence integrity
 * 
 * @param evidenceId - Evidence UUID
 * @returns Integrity verification result
 */
export const verifyEvidence = async (evidenceId: string): Promise<IntegrityVerificationResponse> => {
  const response = await axiosInstance.post<IntegrityVerificationResponse>(
    `/evidence/${evidenceId}/verify`
  );
  return response.data;
};
