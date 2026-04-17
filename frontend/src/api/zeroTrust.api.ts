import axiosInstance from './axios';

export type ManagedPolicyName = 'RETENTION_POLICY' | 'ALERTING_POLICY';

export interface RiskScoreExplanation {
  user_id: string;
  score: number;
  level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  last_updated: string;
  factors: string[];
  explanation: string;
  metrics: Record<string, number>;
  peer_context: Record<string, number>;
  confidence_score: number;
  policy_snapshot: Record<string, number>;
}

export interface RiskPolicyResponse {
  policy: Record<string, number>;
  changed_keys?: string[];
}

export interface ManagedPolicySnapshot {
  policy_name: ManagedPolicyName;
  active_version: number;
  source: 'defaults' | 'persisted';
  payload: Record<string, number>;
  approved_at?: string;
  approved_by?: string;
}

export interface ManagedPolicyVersion {
  id: string;
  policy_name: ManagedPolicyName;
  version_number: number;
  payload: Record<string, number>;
  change_request_id?: string;
  approved_by: string;
  approved_at: string;
  approval_note?: string;
}

export interface ManagedPolicyChangeRequest {
  id: string;
  policy_name: ManagedPolicyName;
  proposed_payload: Record<string, number>;
  reason: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED';
  requested_by: string;
  requested_at: string;
  reviewed_by?: string;
  reviewed_at?: string;
  review_note?: string;
}

export interface ManagedPolicyApprovalResponse {
  request: ManagedPolicyChangeRequest;
  version: ManagedPolicyVersion;
  applied_payload: Record<string, number>;
}

export interface HashMigrationStatus {
  enabled: boolean;
  current_algorithm: string;
  migration_algorithm: string;
  total_evidence: number;
  migrated_evidence: number;
  pending_evidence: number;
  coverage_percent: number;
  supported_algorithms: string[];
}

export interface HashMigrationBackfillResult {
  processed: number;
  stored: number;
  failed: number;
  errors: string[];
  status: HashMigrationStatus;
}

export const getHighRiskUsers = async (threshold?: number): Promise<RiskScoreExplanation[]> => {
  const response = await axiosInstance.get<RiskScoreExplanation[]>('/zero-trust/risk-score/users/high-risk', {
    params: threshold !== undefined ? { threshold } : undefined,
  });
  return response.data;
};

export const getRiskPolicy = async (): Promise<RiskPolicyResponse> => {
  const response = await axiosInstance.get<RiskPolicyResponse>('/zero-trust/risk-score/policy');
  return response.data;
};

export const updateRiskPolicy = async (
  updates: Record<string, number>
): Promise<RiskPolicyResponse> => {
  const response = await axiosInstance.patch<RiskPolicyResponse>('/zero-trust/risk-score/policy', {
    updates,
  });
  return response.data;
};

export const getManagedPolicySnapshot = async (
  policyName: ManagedPolicyName,
): Promise<ManagedPolicySnapshot> => {
  const response = await axiosInstance.get<ManagedPolicySnapshot>(`/zero-trust/policies/${policyName}`);
  return response.data;
};

export const listManagedPolicyVersions = async (
  policyName: ManagedPolicyName,
): Promise<ManagedPolicyVersion[]> => {
  const response = await axiosInstance.get<ManagedPolicyVersion[]>(
    `/zero-trust/policies/${policyName}/versions`,
  );
  return response.data;
};

export const listManagedPolicyChangeRequests = async (
  policyName: ManagedPolicyName,
  statusFilter?: 'PENDING' | 'APPROVED' | 'REJECTED',
): Promise<ManagedPolicyChangeRequest[]> => {
  const response = await axiosInstance.get<ManagedPolicyChangeRequest[]>(
    `/zero-trust/policies/${policyName}/change-requests`,
    {
      params: statusFilter ? { status_filter: statusFilter } : undefined,
    },
  );
  return response.data;
};

export const createManagedPolicyChangeRequest = async (
  policyName: ManagedPolicyName,
  updates: Record<string, number>,
  reason: string,
): Promise<ManagedPolicyChangeRequest> => {
  const response = await axiosInstance.post<ManagedPolicyChangeRequest>(
    `/zero-trust/policies/${policyName}/change-requests`,
    { updates, reason },
  );
  return response.data;
};

export const approveManagedPolicyChangeRequest = async (
  requestId: string,
  reviewNote?: string,
): Promise<ManagedPolicyApprovalResponse> => {
  const response = await axiosInstance.post<ManagedPolicyApprovalResponse>(
    `/zero-trust/policies/change-requests/${requestId}/approve`,
    reviewNote ? { review_note: reviewNote } : {},
  );
  return response.data;
};

export const rejectManagedPolicyChangeRequest = async (
  requestId: string,
  reviewNote?: string,
): Promise<ManagedPolicyChangeRequest> => {
  const response = await axiosInstance.post<ManagedPolicyChangeRequest>(
    `/zero-trust/policies/change-requests/${requestId}/reject`,
    reviewNote ? { review_note: reviewNote } : {},
  );
  return response.data;
};

export const getHashMigrationStatus = async (): Promise<HashMigrationStatus> => {
  const response = await axiosInstance.get<HashMigrationStatus>('/zero-trust/hash-migration/status');
  return response.data;
};

export const startHashMigration = async (
  migrationAlgorithm: string,
): Promise<HashMigrationStatus> => {
  const response = await axiosInstance.post<HashMigrationStatus>('/zero-trust/hash-migration/start', {
    migration_algorithm: migrationAlgorithm,
  });
  return response.data;
};

export const backfillHashMigration = async (
  limit: number,
): Promise<HashMigrationBackfillResult> => {
  const response = await axiosInstance.post<HashMigrationBackfillResult>('/zero-trust/hash-migration/backfill', {
    limit,
  });
  return response.data;
};

export const finalizeHashMigration = async (): Promise<HashMigrationStatus> => {
  const response = await axiosInstance.post<HashMigrationStatus>('/zero-trust/hash-migration/finalize');
  return response.data;
};

export const rollbackHashMigration = async (): Promise<HashMigrationStatus> => {
  const response = await axiosInstance.post<HashMigrationStatus>('/zero-trust/hash-migration/rollback');
  return response.data;
};
