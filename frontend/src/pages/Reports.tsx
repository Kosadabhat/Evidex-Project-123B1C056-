/**
 * Reports Page - EVIDEX
 *
 * Generate and view audit reports and compliance documentation.
 */

import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/useAuth';
import { listEvidence } from '../api/evidence.api';
import {
  downloadReportAsJson,
  downloadReportPdf,
  generateDeletionCertificate,
  generateEvidenceSummaryReport,
  generateCustodyReport,
  getComplianceOverviewReport,
  generateIntegrityCertificate,
  type ComplianceOverviewReport,
  type CustodyReport,
  type DeletionCertificate,
  type EvidenceSummaryReport,
  type IntegrityCertificate,
  type ReportKind,
} from '../api/reports.api';
import type { Evidence } from '../api/evidence.api';
import Layout from '../components/Layout';
import { getUserRole } from '../utils/getUserRole';

type ApiError = {
  response?: {
    status?: number;
    data?: {
      detail?: string;
    } | string;
  };
};

const getStatusCode = (err: unknown): number | undefined => {
  const apiError = err as ApiError;
  return apiError.response?.status;
};

const getErrorDetail = (err: unknown): string | null => {
  const apiError = err as ApiError;
  const payload = apiError.response?.data;

  if (!payload) return null;
  if (typeof payload === 'string') return payload;
  return payload.detail || null;
};

const Reports: React.FC = () => {
    const userRole = getUserRole();
    const canViewComplianceOverview = userRole === 'admin' || userRole === 'auditor' || userRole === 'compliance_officer';

  const navigate = useNavigate();
  const { logout } = useAuth();

  // State
  const [evidenceList, setEvidenceList] = useState<Evidence[]>([]);
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string>('');
  const [reportType, setReportType] = useState<ReportKind>('custody');
  const [isLoading, setIsLoading] = useState(false);
  const [isGenerating, setIsGenerating] = useState(false);
  const [isDownloadingPdf, setIsDownloadingPdf] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [complianceError, setComplianceError] = useState<string | null>(null);
  const [isLoadingCompliance, setIsLoadingCompliance] = useState(false);
  const [complianceOverview, setComplianceOverview] = useState<ComplianceOverviewReport | null>(null);
  const [reportPayload, setReportPayload] = useState<
    CustodyReport | IntegrityCertificate | DeletionCertificate | EvidenceSummaryReport | null
  >(null);

  /**
   * Load evidence list
   */
  const loadEvidence = useCallback(async () => {
    setIsLoading(true);
    setError(null);

    try {
      const data = await listEvidence();
      setEvidenceList(data);
    } catch (err: unknown) {
      console.error('Error loading evidence:', err);
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/login');
      } else {
        setError('Failed to load evidence');
      }
    } finally {
      setIsLoading(false);
    }
  }, [logout, navigate]);

  const loadComplianceOverview = useCallback(async () => {
    if (!canViewComplianceOverview) {
      setComplianceOverview(null);
      setComplianceError(null);
      return;
    }

    setIsLoadingCompliance(true);
    setComplianceError(null);

    try {
      const report = await getComplianceOverviewReport();
      setComplianceOverview(report);
    } catch (err: unknown) {
      console.error('Error loading compliance overview:', err);
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/login');
      } else if (getStatusCode(err) === 403) {
        setComplianceError('Compliance overview is available for admin, auditor, and compliance roles only.');
      } else {
        setComplianceError(getErrorDetail(err) || 'Failed to load compliance overview report');
      }
    } finally {
      setIsLoadingCompliance(false);
    }
  }, [canViewComplianceOverview, logout, navigate]);

  // Load evidence and compliance overview on mount
  useEffect(() => {
    loadEvidence();
    if (canViewComplianceOverview) {
      void loadComplianceOverview();
    }
  }, [canViewComplianceOverview, loadEvidence, loadComplianceOverview]);

  /**
   * Generate report
   */
  const handleGenerateReport = async () => {
    if (!selectedEvidenceId) {
      setError('Please select evidence first');
      return;
    }

    setIsGenerating(true);
    setError(null);
    setReportPayload(null);

    try {
      if (reportType === 'custody') {
        const report = await generateCustodyReport(selectedEvidenceId);
        setReportPayload(report);
      } else if (reportType === 'integrity') {
        const cert = await generateIntegrityCertificate(selectedEvidenceId);
        setReportPayload(cert);
      } else if (reportType === 'deletion') {
        const deletion = await generateDeletionCertificate(selectedEvidenceId);
        setReportPayload(deletion);
      } else {
        const summary = await generateEvidenceSummaryReport(selectedEvidenceId);
        setReportPayload(summary);
      }
    } catch (err: unknown) {
      console.error('Error generating report:', err);
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/login');
      } else if (getStatusCode(err) === 404) {
        setError('Evidence not found');
      } else if (getStatusCode(err) === 403) {
        setError(getErrorDetail(err) || 'You do not have permission to generate this report');
      } else {
        setError(getErrorDetail(err) || 'Failed to generate report');
      }
    } finally {
      setIsGenerating(false);
    }
  };

  /**
   * Download report
   */
  const handleDownloadJson = async () => {
    if (!selectedEvidenceId || !reportPayload) {
      return;
    }

    try {
      await downloadReportAsJson(reportType, selectedEvidenceId, reportPayload);
    } catch (err: unknown) {
      console.error('Error downloading report:', err);
      setError('Failed to download JSON report');
    }
  };

  const handleDownloadPdf = async () => {
    if (!selectedEvidenceId || !reportPayload) {
      return;
    }

    setIsDownloadingPdf(true);
    try {
      await downloadReportPdf(reportType, selectedEvidenceId);
    } catch (err: unknown) {
      console.error('Error downloading PDF:', err);
      setError('Failed to download PDF report');
    } finally {
      setIsDownloadingPdf(false);
    }
  };

  /**
   * Format date
   */
  const formatDate = (dateString: string): string => {
    const date = new Date(dateString);
    return date.toLocaleString();
  };

  const selectedEvidence = evidenceList.find((item) => item.id === selectedEvidenceId) || null;

  const downloadComplianceOverviewJson = async () => {
    if (!complianceOverview) {
      return;
    }

    const blob = new Blob([JSON.stringify(complianceOverview, null, 2)], {
      type: 'application/json',
    });
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'compliance-overview-report.json';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
  };

  const getControlStatusClass = (status: string): string => {
    if (status === 'IMPLEMENTED') return 'badge-success';
    if (status === 'PARTIAL') return 'badge-warning';
    return 'badge-error';
  };

  return (
    <Layout>
      <div className="max-w-6xl mx-auto p-8">
        {/* Header */}
        <div className="section-header">
          <h1 className="section-title m-0">Reports & Compliance</h1>
          <p className="mt-3 mb-0 text-gray-400">
            Generate chain-of-custody reports and integrity certificates
          </p>
        </div>

        {/* Error Message */}
        {error && (
          <div className="alert-error mb-6">
            {error}
          </div>
        )}

        {complianceError && (
          <div className="alert-error mb-6">
            {complianceError}
          </div>
        )}

        <div className="card mb-8 border-2 border-report/30">
          <div className="flex flex-wrap justify-between items-center gap-3 mb-4">
            <h2 className="m-0 text-gray-200">Compliance Overview</h2>
            <div className="flex gap-2">
              <button
                onClick={loadComplianceOverview}
                disabled={isLoadingCompliance || !canViewComplianceOverview}
                className={isLoadingCompliance ? 'btn-secondary btn-disabled' : 'btn-secondary'}
              >
                {isLoadingCompliance ? 'Loading...' : '↻ Refresh Overview'}
              </button>
              <button
                onClick={downloadComplianceOverviewJson}
                disabled={!complianceOverview || !canViewComplianceOverview}
                className={complianceOverview ? 'btn-success' : 'btn-success btn-disabled'}
              >
                ⬇ Download Overview JSON
              </button>
            </div>
          </div>

          {!canViewComplianceOverview ? (
            <div className="text-sm text-gray-400">Compliance overview is available for admin, auditor, and compliance roles only.</div>
          ) : !complianceOverview ? (
            <div className="text-sm text-gray-400">Compliance overview data will appear here after it is loaded.</div>
          ) : (
            <>
              <div className="grid md:grid-cols-2 lg:grid-cols-5 gap-3 mb-5">
                <div className="p-3 rounded border border-dark-100 bg-dark-200/40 text-sm text-gray-300">
                  <div className="text-gray-400">Total Evidence</div>
                  <div className="text-lg text-gray-100 font-bold">{complianceOverview.summary.total_evidence}</div>
                </div>
                <div className="p-3 rounded border border-dark-100 bg-dark-200/40 text-sm text-gray-300">
                  <div className="text-gray-400">Active Evidence</div>
                  <div className="text-lg text-gray-100 font-bold">{complianceOverview.summary.active_evidence}</div>
                </div>
                <div className="p-3 rounded border border-dark-100 bg-dark-200/40 text-sm text-gray-300">
                  <div className="text-gray-400">Open Cases</div>
                  <div className="text-lg text-gray-100 font-bold">{complianceOverview.summary.open_cases}</div>
                </div>
                <div className="p-3 rounded border border-dark-100 bg-dark-200/40 text-sm text-gray-300">
                  <div className="text-gray-400">Closed Cases</div>
                  <div className="text-lg text-gray-100 font-bold">{complianceOverview.summary.closed_cases}</div>
                </div>
                <div className="p-3 rounded border border-dark-100 bg-dark-200/40 text-sm text-gray-300">
                  <div className="text-gray-400">Open Alerts</div>
                  <div className="text-lg text-gray-100 font-bold">{complianceOverview.summary.open_alerts}</div>
                </div>
              </div>

              <div className="space-y-2">
                {complianceOverview.control_mapping.map((control) => (
                  <div key={`${control.standard}-${control.control_id}`} className="p-3 rounded border border-dark-100 bg-dark-200/40 text-sm">
                    <div className="flex flex-wrap justify-between gap-2 mb-1">
                      <div className="text-gray-100 font-semibold">
                        {control.standard} - {control.control_id}
                      </div>
                      <span className={getControlStatusClass(control.status)}>{control.status}</span>
                    </div>
                    <div className="text-gray-300 mb-1">{control.title}</div>
                    <div className="text-xs text-gray-400">Evidence Points: {control.evidence_points.join(', ') || 'None'}</div>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>

        {/* Report Generator */}
        <div className="card mb-8 border-2 border-report/30">
          <h2 className="mt-0 text-gray-200 mb-6">Generate Report</h2>

          <div className="grid gap-6 mb-6">
            <div>
              <label className="block mb-2 font-bold text-gray-300">
                Select Evidence
              </label>
              <select
                value={selectedEvidenceId}
                onChange={(e) => setSelectedEvidenceId(e.target.value)}
                disabled={isGenerating || isLoading}
                className="input-field"
              >
                <option value="">-- Select Evidence --</option>
                {evidenceList.map((evidence) => (
                  <option key={evidence.id} value={evidence.id}>
                    {evidence.filename} ({evidence.sha256_hash.substring(0, 8)}...)
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block mb-2 font-bold text-gray-300">
                Report Type
              </label>
              <select
                value={reportType}
                onChange={(e) => setReportType(e.target.value as ReportKind)}
                disabled={isGenerating}
                className="input-field"
              >
                <option value="custody">Chain-of-Custody Report</option>
                <option value="integrity">Integrity Certificate</option>
                <option value="deletion">Deletion Certificate</option>
                <option value="summary">Evidence Summary Report</option>
              </select>
            </div>
          </div>

          <button
            onClick={handleGenerateReport}
            disabled={!selectedEvidenceId || isGenerating}
            className={!selectedEvidenceId || isGenerating ? 'btn-primary btn-disabled' : 'btn-primary'}
          >
            {isGenerating ? 'Generating...' : 'Generate Report'}
          </button>
        </div>

        {/* Report Display */}
        {reportPayload && (
          <div className="card border-2 border-report/50 shadow-glow mb-8">
            <div className="flex flex-wrap justify-between items-center mb-6 gap-3">
              <h2 className="m-0 text-report capitalize">{reportType} Report</h2>
              <div className="flex gap-2">
                <button onClick={handleDownloadJson} className="btn-success">⬇ Download JSON</button>
                <button
                  onClick={handleDownloadPdf}
                  disabled={isDownloadingPdf}
                  className={isDownloadingPdf ? 'btn-primary btn-disabled' : 'btn-primary'}
                >
                  {isDownloadingPdf ? 'Preparing PDF...' : '⬇ Download PDF'}
                </button>
              </div>
            </div>

            {selectedEvidence && (
              <div className="mb-5 p-4 rounded-lg border border-dark-100 bg-dark-200/40 text-sm text-gray-300">
                <div className="flex flex-wrap gap-4">
                  <span><strong className="text-gray-200">Evidence:</strong> {selectedEvidence.filename}</span>
                  <span><strong className="text-gray-200">Type:</strong> {selectedEvidence.file_type}</span>
                  <span><strong className="text-gray-200">Created:</strong> {formatDate(selectedEvidence.created_at)}</span>
                </div>
              </div>
            )}

            {reportType === 'custody' && (
              <div className="mb-5 p-4 rounded-lg border border-dark-100 bg-dark-200/40 text-sm text-gray-300">
                <div><strong className="text-gray-200">Chain Valid:</strong> {(reportPayload as CustodyReport).custody_chain_valid ? 'Yes' : 'No'}</div>
                <div><strong className="text-gray-200">Custody Events:</strong> {(reportPayload as CustodyReport).custody_timeline.length}</div>
                <div><strong className="text-gray-200">Verifications:</strong> {(reportPayload as CustodyReport).verification_history.length}</div>
              </div>
            )}

            {reportType === 'integrity' && (
              <div className="mb-5 p-4 rounded-lg border border-dark-100 bg-dark-200/40 text-sm text-gray-300">
                <div>
                  <strong className="text-gray-200">Integrity Status:</strong>{' '}
                  <span className={(reportPayload as IntegrityCertificate).integrity_status === 'VALID' ? 'text-success' : 'text-error'}>
                    {(reportPayload as IntegrityCertificate).integrity_status}
                  </span>
                </div>
                <div><strong className="text-gray-200">Last Verified:</strong> {formatDate((reportPayload as IntegrityCertificate).last_verification_timestamp || '')}</div>
              </div>
            )}

            {reportType === 'deletion' && (
              <div className="mb-5 p-4 rounded-lg border border-dark-100 bg-dark-200/40 text-sm text-gray-300">
                <div><strong className="text-gray-200">Deletion Timestamp:</strong> {formatDate((reportPayload as DeletionCertificate).deletion_timestamp)}</div>
                <div><strong className="text-gray-200">Legal Hold Compliant:</strong> {(reportPayload as DeletionCertificate).legal_hold_compliant ? 'Yes' : 'No'}</div>
              </div>
            )}

            {reportType === 'summary' && (
              <div className="mb-5 p-4 rounded-lg border border-dark-100 bg-dark-200/40 text-sm text-gray-300">
                <div><strong className="text-gray-200">Linked Cases:</strong> {(reportPayload as EvidenceSummaryReport).case_links.length}</div>
                <div><strong className="text-gray-200">Related Alerts:</strong> {(reportPayload as EvidenceSummaryReport).related_security_alerts.length}</div>
                <div><strong className="text-gray-200">Total Verifications:</strong> {(reportPayload as EvidenceSummaryReport).verification_summary.total_verifications}</div>
              </div>
            )}

            <div className="p-4 bg-dark-200/50 rounded-lg border border-dark-100">
              <h3 className="mt-0 text-gray-200 mb-3">Raw Report Payload</h3>
              <pre className="text-xs text-gray-300 whitespace-pre-wrap break-words font-mono mb-0">
                {JSON.stringify(reportPayload, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </div>
    </Layout>
  );
};

export default Reports;
