/**
 * Compliance Officer Dashboard
 *
 * Dashboard for compliance officers with read-only access to evidence and reporting.
 */

import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import Layout from '../components/Layout';
import { isAdmin, isComplianceOfficer } from '../utils/getUserRole';
import { listEvidence } from '../api/evidence.api';
import { listCases } from '../api/cases.api';
import {
  createComplianceMapping,
  downloadComplianceAuditPackageJson,
  downloadComplianceAuditPackagePdf,
  generateComplianceAuditPackage,
  getCompliancePosture,
  listComplianceControls,
  type ComplianceAuditPackage,
  type ComplianceControl,
  type CompliancePosture,
  type ComplianceStatus,
} from '../api/compliance.api';
import type { Case, Evidence } from '../types';

const ComplianceDashboard: React.FC = () => {
  const navigate = useNavigate();
  const [stats, setStats] = useState({
    totalEvidence: 0,
    totalCases: 0,
    closedCases: 0,
  });
  const [evidenceList, setEvidenceList] = useState<Evidence[]>([]);
  const [caseList, setCaseList] = useState<Case[]>([]);
  const [controls, setControls] = useState<ComplianceControl[]>([]);
  const [posture, setPosture] = useState<CompliancePosture | null>(null);
  const [auditPackage, setAuditPackage] = useState<ComplianceAuditPackage | null>(null);
  const [standardFilter, setStandardFilter] = useState('ALL');
  const [mappingControlId, setMappingControlId] = useState('');
  const [mappingEvidenceId, setMappingEvidenceId] = useState('');
  const [mappingCaseId, setMappingCaseId] = useState('');
  const [mappingStatus, setMappingStatus] = useState<'LINKED' | 'VERIFIED' | 'EXCEPTION'>('LINKED');
  const [mappingNotes, setMappingNotes] = useState('');
  const [mappingReportType, setMappingReportType] = useState('');
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [isSubmittingMapping, setIsSubmittingMapping] = useState(false);
  const [isRefreshingPackage, setIsRefreshingPackage] = useState(false);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!isComplianceOfficer() && !isAdmin()) {
      navigate('/dashboard');
      return;
    }

    const loadStats = async () => {
      const selectedStandard = standardFilter === 'ALL' ? undefined : standardFilter;

      try {
        const [evidenceData, casesData, controlsData, postureData, packageData] = await Promise.all([
          listEvidence(),
          listCases(),
          listComplianceControls(selectedStandard),
          getCompliancePosture(selectedStandard),
          generateComplianceAuditPackage(selectedStandard),
        ]);

        const closedCases = casesData.filter((c: Case) => c.status === 'CLOSED').length;

        setStats({
          totalEvidence: evidenceData.length,
          totalCases: casesData.length,
          closedCases,
        });
        setEvidenceList(evidenceData);
        setCaseList(casesData);
        setControls(controlsData);
        setPosture(postureData);
        setAuditPackage(packageData);

        if (!mappingControlId && controlsData.length > 0) {
          setMappingControlId(controlsData[0].id);
        }
      } catch (error) {
        console.error('Failed to load compliance dashboard stats:', error);
      } finally {
        setLoading(false);
      }
    };

    loadStats();
  }, [navigate, standardFilter, mappingControlId]);

  const refreshAuditPackage = async () => {
    const selectedStandard = standardFilter === 'ALL' ? undefined : standardFilter;
    setIsRefreshingPackage(true);
    setActionMessage(null);

    try {
      const payload = await generateComplianceAuditPackage(selectedStandard);
      setAuditPackage(payload);
      setActionMessage('Audit package refreshed.');
    } catch (error) {
      console.error('Failed to refresh compliance audit package:', error);
      setActionMessage('Failed to refresh audit package. Please retry.');
    } finally {
      setIsRefreshingPackage(false);
    }
  };

  const handleCreateMapping = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setActionMessage(null);

    if (!mappingControlId) {
      setActionMessage('Select a control before creating a mapping.');
      return;
    }

    if (!mappingEvidenceId && !mappingCaseId && !mappingReportType.trim()) {
      setActionMessage('Provide at least one mapping reference: evidence, case, or report type.');
      return;
    }

    setIsSubmittingMapping(true);

    try {
      await createComplianceMapping({
        control_uuid: mappingControlId,
        evidence_id: mappingEvidenceId || undefined,
        case_id: mappingCaseId || undefined,
        report_type: mappingReportType.trim() || undefined,
        mapping_status: mappingStatus,
        notes: mappingNotes.trim() || undefined,
      });

      setMappingNotes('');
      setMappingReportType('');
      setMappingEvidenceId('');
      setMappingCaseId('');
      setActionMessage('Control mapping created successfully.');

      const selectedStandard = standardFilter === 'ALL' ? undefined : standardFilter;
      const [controlsData, postureData, packageData] = await Promise.all([
        listComplianceControls(selectedStandard),
        getCompliancePosture(selectedStandard),
        generateComplianceAuditPackage(selectedStandard),
      ]);

      setControls(controlsData);
      setPosture(postureData);
      setAuditPackage(packageData);
    } catch (error) {
      console.error('Failed to create compliance mapping:', error);
      setActionMessage('Failed to create mapping. Verify inputs and retry.');
    } finally {
      setIsSubmittingMapping(false);
    }
  };

  const uniqueStandards = Array.from(new Set(controls.map((control) => control.standard))).sort();

  const statusClass = (status: ComplianceStatus): string => {
    if (status === 'IMPLEMENTED') {
      return 'text-success text-xs font-bold';
    }
    if (status === 'PARTIAL') {
      return 'text-warning text-xs font-bold';
    }
    return 'text-error text-xs font-bold';
  };

  return (
    <Layout>
      <div className="p-8">
        <div className="section-header">
          <h1 className="section-title">Compliance Dashboard</h1>
        </div>

        <section className="role-brief role-brief-compliance">
          <div className="role-brief-head">
            <div>
              <span className="role-label">Role Profile</span>
              <h2 className="role-identity-title">Governance Console: Compliance Officer</h2>
              <p className="role-identity-text">
                You map operational artifacts to control obligations and maintain external audit readiness.
              </p>
            </div>
            <div className="role-signature">COMPLIANCE / CONTROL ASSURANCE</div>
          </div>

          <div className="role-brief-grid">
            <div className="role-brief-card">
              <h3>Permissions Checklist</h3>
              <ul className="role-checklist">
                <li>View evidence, cases, incidents, and reports</li>
                <li>Manage control mapping relationships</li>
                <li>Generate compliance posture and package exports</li>
                <li>Review governance metrics without evidence mutation</li>
              </ul>
            </div>
            <div className="role-brief-card">
              <h3>Operational Duties</h3>
              <ul className="role-checklist">
                <li>Track open control gaps and remediation evidence</li>
                <li>Keep control-to-artifact mappings current</li>
                <li>Prepare audit packages for stakeholder review</li>
                <li>Validate retention and reporting policy coverage</li>
              </ul>
            </div>
            <div className="role-brief-card">
              <h3>Unique To This Role</h3>
              <ul className="role-unique-list">
                <li>Owns control posture narrative and coverage percentages</li>
                <li>Operates compliance package export workflow</li>
                <li>Aligns legal/compliance standards to live system artifacts</li>
              </ul>
            </div>
          </div>
        </section>

        {loading ? (
          <p className="text-gray-400">Syncing compliance control posture...</p>
        ) : (
          <>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-12">
              <div className="stat-card border-2 border-primary-500/20">
                <div className="stat-number text-primary-400">{stats.totalEvidence}</div>
                <div className="stat-label">Total Evidence Files</div>
              </div>

              <div className="stat-card border-2 border-success/20">
                <div className="stat-number text-success">{stats.totalCases}</div>
                <div className="stat-label">Total Cases</div>
              </div>

              <div className="stat-card border-2 border-dark-100">
                <div className="stat-number text-gray-400">{stats.closedCases}</div>
                <div className="stat-label">Closed Cases</div>
              </div>
            </div>

            <h2 className="text-gray-200 mb-4 text-xl font-bold">Compliance Functions</h2>
            <div className="role-action-grid mb-12">
              <div
                onClick={() => navigate('/evidence')}
                className="role-action-card"
              >
                <span className="role-action-code">EVID</span>
                <h3 className="role-action-title">Review Evidence</h3>
                <p className="role-action-text">
                  Verify integrity posture and evidence controls
                </p>
              </div>

              <div
                onClick={() => navigate('/reports')}
                className="role-action-card"
              >
                <span className="role-action-code">RPT</span>
                <h3 className="role-action-title">Generate Reports</h3>
                <p className="role-action-text">
                  Produce custody and integrity reports for audits
                </p>
              </div>

              <div
                onClick={() => navigate('/cases')}
                className="role-action-card"
              >
                <span className="role-action-code">CASE</span>
                <h3 className="role-action-title">Review Cases</h3>
                <p className="role-action-text">
                  Review investigation case status and evidence mapping
                </p>
              </div>
            </div>

            <div className="card mb-6 border-2 border-warning/30 bg-warning/5">
              <h3 className="mt-0 text-warning mb-4">Compliance Guidelines</h3>
              <ul className="mb-0 text-gray-300 leading-relaxed space-y-2">
                <li><strong className="text-gray-200">Read-Only Access:</strong> Compliance officers cannot modify evidence or case data</li>
                <li><strong className="text-gray-200">Integrity Controls:</strong> Verify hash status and custody chain continuity regularly</li>
                <li><strong className="text-gray-200">Reporting:</strong> Generate audit-ready reports for legal and regulatory requests</li>
                <li><strong className="text-gray-200">Traceability:</strong> All actions are logged for accountability and investigations</li>
              </ul>
            </div>

            <div className="card mb-6 border-2 border-report/25">
              <div className="flex flex-wrap justify-between gap-3 items-center mb-4">
                <h3 className="mt-0 mb-0 text-report">Module 15 Control Mapping</h3>
                <div className="flex gap-2 items-center">
                  <label htmlFor="standard-filter" className="text-xs text-gray-400">Standard</label>
                  <select
                    id="standard-filter"
                    value={standardFilter}
                    onChange={(event) => setStandardFilter(event.target.value)}
                    className="bg-dark-100 border border-dark-100 rounded px-3 py-2 text-sm text-gray-200"
                  >
                    <option value="ALL">All Standards</option>
                    {uniqueStandards.map((standard) => (
                      <option key={standard} value={standard}>{standard}</option>
                    ))}
                  </select>
                </div>
              </div>

              {posture && (
                <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
                  <div className="p-3 rounded-lg border border-dark-100 bg-dark-100/30 text-sm text-gray-300">
                    <div className="text-xs text-gray-500 mb-1">Coverage</div>
                    <div className="text-lg font-bold text-primary-300">{posture.coverage_percentage}%</div>
                  </div>
                  <div className="p-3 rounded-lg border border-dark-100 bg-dark-100/30 text-sm text-gray-300">
                    <div className="text-xs text-gray-500 mb-1">Implemented</div>
                    <div className="text-lg font-bold text-success">{posture.implemented_controls}</div>
                  </div>
                  <div className="p-3 rounded-lg border border-dark-100 bg-dark-100/30 text-sm text-gray-300">
                    <div className="text-xs text-gray-500 mb-1">Partial</div>
                    <div className="text-lg font-bold text-warning">{posture.partial_controls}</div>
                  </div>
                  <div className="p-3 rounded-lg border border-dark-100 bg-dark-100/30 text-sm text-gray-300">
                    <div className="text-xs text-gray-500 mb-1">Not Implemented</div>
                    <div className="text-lg font-bold text-error">{posture.not_implemented_controls}</div>
                  </div>
                  <div className="p-3 rounded-lg border border-dark-100 bg-dark-100/30 text-sm text-gray-300">
                    <div className="text-xs text-gray-500 mb-1">Mapped Artifacts</div>
                    <div className="text-lg font-bold text-report">{posture.total_mappings}</div>
                  </div>
                </div>
              )}
            </div>

            {posture && (
              <div className="card mb-6 border-2 border-error/25">
                <h3 className="mt-0 mb-4 text-error">Open Gaps</h3>
                {posture.open_gaps.length === 0 ? (
                  <p className="text-success text-sm mb-0">No open gaps detected for selected standard.</p>
                ) : (
                  <div className="space-y-3">
                    {posture.open_gaps.map((gap) => (
                      <div key={gap.control_uuid} className="p-3 rounded-lg border border-dark-100 bg-dark-100/20">
                        <div className="flex justify-between gap-2 flex-wrap mb-2">
                          <div className="text-sm text-gray-200 font-semibold">{gap.control_id} - {gap.title}</div>
                          <span className={statusClass(gap.status as ComplianceStatus)}>{gap.status}</span>
                        </div>
                        <div className="text-xs text-gray-500 mb-1">{gap.standard}</div>
                        <div className="text-xs text-gray-400">Mappings: {gap.mapping_count}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            <div className="card mb-6 border-2 border-primary-500/25">
              <h3 className="mt-0 mb-4 text-primary-300">Create Control Mapping</h3>
              <form onSubmit={handleCreateMapping} className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label htmlFor="mapping-control" className="block text-xs text-gray-400 mb-1">Control</label>
                  <select
                    id="mapping-control"
                    value={mappingControlId}
                    onChange={(event) => setMappingControlId(event.target.value)}
                    className="w-full bg-dark-100 border border-dark-100 rounded px-3 py-2 text-sm text-gray-200"
                    required
                  >
                    <option value="" disabled>Select control</option>
                    {controls.map((control) => (
                      <option key={control.id} value={control.id}>{control.control_id} - {control.title}</option>
                    ))}
                  </select>
                </div>

                <div>
                  <label htmlFor="mapping-status" className="block text-xs text-gray-400 mb-1">Mapping Status</label>
                  <select
                    id="mapping-status"
                    value={mappingStatus}
                    onChange={(event) => setMappingStatus(event.target.value as 'LINKED' | 'VERIFIED' | 'EXCEPTION')}
                    className="w-full bg-dark-100 border border-dark-100 rounded px-3 py-2 text-sm text-gray-200"
                  >
                    <option value="LINKED">Linked</option>
                    <option value="VERIFIED">Verified</option>
                    <option value="EXCEPTION">Exception</option>
                  </select>
                </div>

                <div>
                  <label htmlFor="mapping-evidence" className="block text-xs text-gray-400 mb-1">Evidence (optional)</label>
                  <select
                    id="mapping-evidence"
                    value={mappingEvidenceId}
                    onChange={(event) => setMappingEvidenceId(event.target.value)}
                    className="w-full bg-dark-100 border border-dark-100 rounded px-3 py-2 text-sm text-gray-200"
                  >
                    <option value="">None</option>
                    {evidenceList.map((evidence) => (
                      <option key={evidence.id} value={evidence.id}>{evidence.filename}</option>
                    ))}
                  </select>
                </div>

                <div>
                  <label htmlFor="mapping-case" className="block text-xs text-gray-400 mb-1">Case (optional)</label>
                  <select
                    id="mapping-case"
                    value={mappingCaseId}
                    onChange={(event) => setMappingCaseId(event.target.value)}
                    className="w-full bg-dark-100 border border-dark-100 rounded px-3 py-2 text-sm text-gray-200"
                  >
                    <option value="">None</option>
                    {caseList.map((caseItem) => (
                      <option key={caseItem.id} value={caseItem.id}>{caseItem.title}</option>
                    ))}
                  </select>
                </div>

                <div>
                  <label htmlFor="mapping-report-type" className="block text-xs text-gray-400 mb-1">Report Type (optional)</label>
                  <input
                    id="mapping-report-type"
                    value={mappingReportType}
                    onChange={(event) => setMappingReportType(event.target.value)}
                    className="w-full bg-dark-100 border border-dark-100 rounded px-3 py-2 text-sm text-gray-200"
                    placeholder="SUMMARY, CUSTODY, INTEGRITY"
                  />
                </div>

                <div>
                  <label htmlFor="mapping-notes" className="block text-xs text-gray-400 mb-1">Notes (optional)</label>
                  <input
                    id="mapping-notes"
                    value={mappingNotes}
                    onChange={(event) => setMappingNotes(event.target.value)}
                    className="w-full bg-dark-100 border border-dark-100 rounded px-3 py-2 text-sm text-gray-200"
                    placeholder="Control-to-artifact rationale"
                  />
                </div>

                <div className="md:col-span-2 flex flex-wrap gap-3 items-center">
                  <button
                    type="submit"
                    disabled={isSubmittingMapping}
                    className="btn-primary disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    {isSubmittingMapping ? 'Creating Mapping...' : 'Create Mapping'}
                  </button>
                  {actionMessage && <span className="text-xs text-gray-300">{actionMessage}</span>}
                </div>
              </form>
            </div>

            {auditPackage && (
              <div className="card mb-6 border-2 border-warning/30 bg-warning/5">
                <div className="flex flex-wrap justify-between gap-3 items-center mb-4">
                  <h3 className="mt-0 mb-0 text-warning">Audit Package</h3>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={refreshAuditPackage}
                      disabled={isRefreshingPackage}
                      className="btn-secondary disabled:opacity-50 disabled:cursor-not-allowed"
                    >
                      {isRefreshingPackage ? 'Refreshing...' : 'Refresh'}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        void downloadComplianceAuditPackageJson(standardFilter === 'ALL' ? undefined : standardFilter);
                      }}
                      className="btn-secondary"
                    >
                      Export JSON
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        void downloadComplianceAuditPackagePdf(standardFilter === 'ALL' ? undefined : standardFilter);
                      }}
                      className="btn-primary"
                    >
                      Export PDF
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                  <div className="p-3 rounded-lg border border-dark-100 bg-dark-100/20 text-sm text-gray-300">
                    <div className="text-xs text-gray-500 mb-1">Controls In Scope</div>
                    <div className="text-lg font-bold text-gray-100">{auditPackage.controls_in_scope}</div>
                  </div>
                  <div className="p-3 rounded-lg border border-dark-100 bg-dark-100/20 text-sm text-gray-300">
                    <div className="text-xs text-gray-500 mb-1">Mappings In Scope</div>
                    <div className="text-lg font-bold text-gray-100">{auditPackage.mappings_in_scope}</div>
                  </div>
                  <div className="p-3 rounded-lg border border-dark-100 bg-dark-100/20 text-sm text-gray-300">
                    <div className="text-xs text-gray-500 mb-1">Linked Evidence</div>
                    <div className="text-lg font-bold text-gray-100">{auditPackage.linked_evidence_count}</div>
                  </div>
                  <div className="p-3 rounded-lg border border-dark-100 bg-dark-100/20 text-sm text-gray-300">
                    <div className="text-xs text-gray-500 mb-1">Open Gaps</div>
                    <div className="text-lg font-bold text-error">{auditPackage.open_gap_count}</div>
                  </div>
                </div>
              </div>
            )}

            <div className="card mb-6 border-2 border-primary-500/25">
              <h3 className="mt-0 mb-4 text-primary-300">Control Catalog</h3>
              <div className="space-y-3">
                {controls.map((control) => (
                  <div key={control.id} className="p-3 rounded-lg border border-dark-100 bg-dark-100/20">
                    <div className="flex justify-between gap-2 flex-wrap mb-2">
                      <div className="text-sm text-gray-200 font-semibold">{control.control_id} - {control.title}</div>
                      <span className={statusClass(control.status)}>{control.status}</span>
                    </div>
                    <div className="text-xs text-gray-500 mb-1">{control.standard}</div>
                    <div className="text-xs text-gray-400">Owner: {control.owner_role}</div>
                  </div>
                ))}
              </div>
            </div>

          </>
        )}
      </div>
    </Layout>
  );
};

export default ComplianceDashboard;
