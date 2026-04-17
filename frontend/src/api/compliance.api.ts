import axiosInstance from './axios';

export type ComplianceStatus = 'IMPLEMENTED' | 'PARTIAL' | 'NOT_IMPLEMENTED';

export interface ComplianceControl {
  id: string;
  standard: string;
  control_id: string;
  title: string;
  description?: string;
  owner_role: string;
  status: ComplianceStatus;
  evidence_required: boolean;
  created_at: string;
  updated_at: string;
}

export interface ComplianceGapItem {
  control_uuid: string;
  control_id: string;
  standard: string;
  title: string;
  status: ComplianceStatus;
  mapping_count: number;
}

export interface CompliancePosture {
  generated_at: string;
  standard_filter?: string;
  total_controls: number;
  implemented_controls: number;
  partial_controls: number;
  not_implemented_controls: number;
  total_mappings: number;
  coverage_percentage: number;
  open_gaps: ComplianceGapItem[];
}

export interface ComplianceAuditPackage {
  generated_at: string;
  standard_filter?: string;
  controls_in_scope: number;
  mappings_in_scope: number;
  linked_evidence_count: number;
  linked_case_count: number;
  open_gap_count: number;
  recent_report_events: Array<{
    action: string;
    timestamp: string;
    resource_type?: string;
    resource_id?: string;
    user_id?: string;
  }>;
  controls: ComplianceControl[];
  posture: CompliancePosture;
}

export interface ComplianceMappingCreateRequest {
  control_uuid: string;
  evidence_id?: string;
  case_id?: string;
  report_type?: string;
  report_reference?: string;
  mapping_status?: 'LINKED' | 'VERIFIED' | 'EXCEPTION';
  notes?: string;
}

export interface ComplianceMappingResponse {
  id: string;
  control_uuid: string;
  evidence_id?: string;
  case_id?: string;
  report_type?: string;
  report_reference?: string;
  mapping_status: string;
  mapped_by: string;
  notes?: string;
  created_at: string;
}

export const listComplianceControls = async (
  standard?: string,
  statusFilter?: ComplianceStatus,
): Promise<ComplianceControl[]> => {
  const response = await axiosInstance.get<ComplianceControl[]>('/compliance/controls', {
    params: {
      ...(standard ? { standard } : {}),
      ...(statusFilter ? { status_filter: statusFilter } : {}),
    },
  });
  return response.data;
};

export const getCompliancePosture = async (standard?: string): Promise<CompliancePosture> => {
  const response = await axiosInstance.get<CompliancePosture>('/compliance/posture', {
    params: standard ? { standard } : undefined,
  });
  return response.data;
};

export const createComplianceMapping = async (
  payload: ComplianceMappingCreateRequest,
): Promise<ComplianceMappingResponse> => {
  const response = await axiosInstance.post<ComplianceMappingResponse>('/compliance/mappings', payload);
  return response.data;
};

export const generateComplianceAuditPackage = async (
  standard?: string,
): Promise<ComplianceAuditPackage> => {
  const response = await axiosInstance.get<ComplianceAuditPackage>('/compliance/audit-package', {
    params: standard ? { standard } : undefined,
  });
  return response.data;
};

export const downloadComplianceAuditPackagePdf = async (standard?: string): Promise<void> => {
  const response = await axiosInstance.get<Blob>('/compliance/audit-package/pdf', {
    params: standard ? { standard } : undefined,
    responseType: 'blob',
  });

  const blob = new Blob([response.data], { type: 'application/pdf' });
  const url = window.URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = standard ? `compliance-audit-package-${standard}.pdf` : 'compliance-audit-package.pdf';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.URL.revokeObjectURL(url);
};

export const downloadComplianceAuditPackageJson = async (standard?: string): Promise<void> => {
  const payload = await generateComplianceAuditPackage(standard);
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = window.URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = standard ? `compliance-audit-package-${standard}.json` : 'compliance-audit-package.json';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.URL.revokeObjectURL(url);
};
