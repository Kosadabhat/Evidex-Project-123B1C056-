/**
 * Reports API - EVIDEX
 * 
 * Handles reporting and compliance documentation API calls
 */

import axiosInstance from './axios';

export type ReportKind = 'custody' | 'integrity' | 'deletion' | 'summary';

export interface SignedReportMetadata {
  report_signature: string;
  signature_key_id: string;
  public_key: string;
  signed_at: string;
}

export interface CustodyReport extends SignedReportMetadata {
  report_generated_at: string;
  compliance_standards: string[];
  evidence: {
    evidence_id: string;
    filename: string;
    file_type: string;
    file_size: number;
    sha256_hash: string;
    uploaded_by: string;
    created_at: string;
  };
  custody_timeline: Array<{
    action: string;
    performed_by: string;
    timestamp: string;
    curr_hash: string;
    signature?: string;
    signature_key_id?: string;
  }>;
  custody_chain_valid: boolean;
  evidence_signature_valid?: boolean;
  evidence_sealed?: boolean;
  evidence_sealed_at?: string;
  verification_history: Array<{
    verification_timestamp: string;
    integrity_status: string;
    verified_by: string;
  }>;
}

export interface IntegrityCertificate extends SignedReportMetadata {
  certificate_generated_at: string;
  compliance_standards: string[];
  evidence_id: string;
  filename: string;
  original_sha256_hash: string;
  last_verification_timestamp?: string;
  integrity_status: string;
  verifier_id?: string;
  verifier_role?: string;
  statement: string;
}

export interface DeletionCertificate extends SignedReportMetadata {
  certificate_generated_at: string;
  compliance_standards: string[];
  evidence_id: string;
  filename: string;
  original_sha256_hash: string;
  deletion_timestamp: string;
  deleted_by?: string;
  deleter_role?: string;
  deletion_reason?: string;
  legal_hold_compliant?: boolean;
  statement: string;
}

export interface EvidenceSummaryReport extends SignedReportMetadata {
  report_generated_at: string;
  compliance_standards: string[];
  evidence: {
    evidence_id: string;
    filename: string;
    file_type: string;
    file_size: number;
    sha256_hash: string;
    status: string;
    retention_until?: string;
    created_at: string;
    status_updated_at?: string;
  };
  case_links: Array<{
    case_id: string;
    title: string;
    status: string;
    linked_at: string;
    linked_by: string;
  }>;
  verification_summary: {
    total_verifications: number;
    last_verified_at?: string;
    last_verified_by?: string;
    last_integrity_status: string;
  };
  related_security_alerts: Array<{
    alert_id: string;
    alert_type: string;
    severity: string;
    created_at: string;
    resolved: boolean;
  }>;
  lifecycle_events: Array<{
    action: string;
    performed_by: string;
    timestamp: string;
  }>;
}

export interface ComplianceControlMapping {
  standard: string;
  control_id: string;
  title: string;
  status: 'IMPLEMENTED' | 'PARTIAL' | 'NOT_IMPLEMENTED';
  evidence_points: string[];
}

export interface ComplianceOverviewReport extends SignedReportMetadata {
  generated_at: string;
  summary: {
    total_evidence: number;
    active_evidence: number;
    archived_evidence: number;
    legal_hold_evidence: number;
    deleted_evidence: number;
    total_cases: number;
    open_cases: number;
    closed_cases: number;
    total_alerts: number;
    open_alerts: number;
  };
  control_mapping: ComplianceControlMapping[];
  reporting_capabilities: {
    json_exports: boolean;
    pdf_exports: boolean;
    digital_report_signatures: boolean;
    signed_custody_export: boolean;
  };
}

/**
 * Generate chain-of-custody report for evidence
 * 
 * @param evidenceId - Evidence UUID
 * @returns Complete custody report
 */
export const generateCustodyReport = async (
  evidenceId: string
): Promise<CustodyReport> => {
  const response = await axiosInstance.get<CustodyReport>(
    `/reports/evidence/${evidenceId}/custody`
  );
  return response.data;
};

/**
 * Generate integrity certificate for evidence
 * 
 * @param evidenceId - Evidence UUID
 * @returns Integrity certificate
 */
export const generateIntegrityCertificate = async (
  evidenceId: string
): Promise<IntegrityCertificate> => {
  const response = await axiosInstance.get<IntegrityCertificate>(
    `/reports/evidence/${evidenceId}/integrity`
  );
  return response.data;
};

export const generateDeletionCertificate = async (
  evidenceId: string,
): Promise<DeletionCertificate> => {
  const response = await axiosInstance.get<DeletionCertificate>(
    `/reports/evidence/${evidenceId}/deletion`
  );
  return response.data;
};

export const generateEvidenceSummaryReport = async (
  evidenceId: string,
): Promise<EvidenceSummaryReport> => {
  const response = await axiosInstance.get<EvidenceSummaryReport>(
    `/reports/evidence/${evidenceId}/summary`
  );
  return response.data;
};

export const getComplianceOverviewReport = async (): Promise<ComplianceOverviewReport> => {
  const response = await axiosInstance.get<ComplianceOverviewReport>(
    '/reports/compliance/overview'
  );
  return response.data;
};

const reportPdfEndpoint = (evidenceId: string, reportType: ReportKind): string => {
  if (reportType === 'custody') return `/reports/evidence/${evidenceId}/custody/pdf`;
  if (reportType === 'integrity') return `/reports/evidence/${evidenceId}/integrity/pdf`;
  if (reportType === 'deletion') return `/reports/evidence/${evidenceId}/deletion/pdf`;
  return `/reports/evidence/${evidenceId}/summary/pdf`;
};

const reportJsonFilename = (reportType: ReportKind, evidenceId: string): string =>
  `${reportType}-report-${evidenceId}.json`;

const reportPdfFilename = (reportType: ReportKind, evidenceId: string): string =>
  `${reportType}-report-${evidenceId}.pdf`;

export const downloadReportAsJson = async (
  reportType: ReportKind,
  evidenceId: string,
  payload: unknown,
): Promise<void> => {
  const blob = new Blob([JSON.stringify(payload, null, 2)], {
    type: 'application/json',
  });
  const url = window.URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = reportJsonFilename(reportType, evidenceId);
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.URL.revokeObjectURL(url);
};

export const downloadReportPdf = async (
  reportType: ReportKind,
  evidenceId: string,
): Promise<void> => {
  const endpoint = reportPdfEndpoint(evidenceId, reportType);
  const response = await axiosInstance.get<Blob>(endpoint, { responseType: 'blob' });
  const blob = new Blob([response.data], { type: 'application/pdf' });
  const url = window.URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = reportPdfFilename(reportType, evidenceId);
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.URL.revokeObjectURL(url);
};

/**
 * Download custody report as JSON
 * 
 * @param evidenceId - Evidence UUID
 * @param filename - Filename for download
 */
export const downloadCustodyReport = async (
  evidenceId: string,
  filename?: string
): Promise<void> => {
  const report = await generateCustodyReport(evidenceId);
  const blob = new Blob([JSON.stringify(report, null, 2)], {
    type: 'application/json',
  });
  const url = window.URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename || `custody-report-${evidenceId}.json`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.URL.revokeObjectURL(url);
};

/**
 * Download integrity certificate as JSON
 * 
 * @param evidenceId - Evidence UUID
 * @param filename - Filename for download
 */
export const downloadIntegrityCertificate = async (
  evidenceId: string,
  filename?: string
): Promise<void> => {
  const certificate = await generateIntegrityCertificate(evidenceId);
  const blob = new Blob([JSON.stringify(certificate, null, 2)], {
    type: 'application/json',
  });
  const url = window.URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename || `integrity-certificate-${evidenceId}.json`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.URL.revokeObjectURL(url);
};
