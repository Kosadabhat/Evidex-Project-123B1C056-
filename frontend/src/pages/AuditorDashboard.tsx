/**
 * Auditor Dashboard
 *
 * Dashboard for auditors with read-only access to evidence and reports
 */

import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import Layout from '../components/Layout';
import { isAuditor, isAdmin } from '../utils/getUserRole';
import { listEvidence } from '../api/evidence.api';
import { listCases } from '../api/cases.api';
import type { Case } from '../types';

const AuditorDashboard: React.FC = () => {
  const navigate = useNavigate();
  const [stats, setStats] = useState({
    totalEvidence: 0,
    totalCases: 0,
    closedCases: 0
  });
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    // Redirect if not auditor or admin
    if (!isAuditor() && !isAdmin()) {
      navigate('/dashboard');
      return;
    }

    // Load dashboard statistics
    const loadStats = async () => {
      try {
        const [evidenceData, casesData] = await Promise.all([
          listEvidence(),
          listCases()
        ]);

        const closedCases = casesData.filter((c: Case) => c.status === 'CLOSED').length;

        setStats({
          totalEvidence: evidenceData.length,
          totalCases: casesData.length,
          closedCases
        });
      } catch (error) {
        console.error('Failed to load dashboard stats:', error);
      } finally {
        setLoading(false);
      }
    };

    loadStats();
  }, [navigate]);

  return (
    <Layout>
      <div className="p-8">
        <div className="section-header">
          <h1 className="section-title">Auditor Dashboard</h1>
        </div>

        <section className="role-brief role-brief-auditor">
          <div className="role-brief-head">
            <div>
              <span className="role-label">Role Profile</span>
              <h2 className="role-identity-title">Assurance Console: Auditor</h2>
              <p className="role-identity-text">
                You validate forensic integrity, custody traceability, and defensible reporting quality.
              </p>
            </div>
            <div className="role-signature">AUDITOR / ASSURANCE TRACK</div>
          </div>

          <div className="role-brief-grid">
            <div className="role-brief-card">
              <h3>Permissions Checklist</h3>
              <ul className="role-checklist">
                <li>Read evidence, cases, incidents, and reports</li>
                <li>Run integrity and custody report generation</li>
                <li>Access compliance overview reporting</li>
                <li>Review without modifying operational records</li>
              </ul>
            </div>
            <div className="role-brief-card">
              <h3>Operational Duties</h3>
              <ul className="role-checklist">
                <li>Review chain-of-custody continuity for legal readiness</li>
                <li>Validate report evidence against system telemetry</li>
                <li>Escalate findings when integrity risk is detected</li>
                <li>Provide objective audit trail attestation</li>
              </ul>
            </div>
            <div className="role-brief-card">
              <h3>Unique To This Role</h3>
              <ul className="role-unique-list">
                <li>Independent assurance focus without case ownership bias</li>
                <li>Primary producer of defensible audit narratives</li>
                <li>Cross-checks controls across evidence and case domains</li>
              </ul>
            </div>
          </div>
        </section>

        {loading ? (
          <p className="text-gray-400">Syncing audit telemetry...</p>
        ) : (
          <>
            {/* Statistics Grid */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-12">
              <div className="stat-card border-2 border-primary-500/20">
                <div className="stat-number text-primary-400">
                  {stats.totalEvidence}
                </div>
                <div className="stat-label">Total Evidence Files</div>
              </div>

              <div className="stat-card border-2 border-success/20">
                <div className="stat-number text-success">
                  {stats.totalCases}
                </div>
                <div className="stat-label">Total Cases</div>
              </div>

              <div className="stat-card border-2 border-dark-100">
                <div className="stat-number text-gray-400">
                  {stats.closedCases}
                </div>
                <div className="stat-label">Closed Cases</div>
              </div>
            </div>

            {/* Quick Actions */}
            <h2 className="text-gray-200 mb-4 text-xl font-bold">Audit Functions</h2>
            <div className="role-action-grid mb-12">
              <div
                onClick={() => navigate('/evidence')}
                className="role-action-card"
              >
                <span className="role-action-code">EVID</span>
                <h3 className="role-action-title">Review Evidence</h3>
                <p className="role-action-text">
                  Audit evidence files and verify integrity status
                </p>
              </div>

              <div
                onClick={() => navigate('/reports')}
                className="role-action-card"
              >
                <span className="role-action-code">RPT</span>
                <h3 className="role-action-title">Generate Reports</h3>
                <p className="role-action-text">
                  Create chain-of-custody and integrity certification reports
                </p>
              </div>

              <div
                onClick={() => navigate('/cases')}
                className="role-action-card"
              >
                <span className="role-action-code">CASE</span>
                <h3 className="role-action-title">Review Cases</h3>
                <p className="role-action-text">
                  Audit case files and investigation records
                </p>
              </div>
            </div>

            {/* Audit Guidelines */}
            <div className="card mb-6 border-2 border-warning/30 bg-warning/5">
              <h3 className="mt-0 text-warning mb-4">Auditor Guidelines</h3>
              <ul className="mb-0 text-gray-300 leading-relaxed space-y-2">
                <li><strong className="text-gray-200">Read-Only Access:</strong> Auditors have view-only permissions for evidence and cases</li>
                <li><strong className="text-gray-200">Chain of Custody:</strong> Review custody reports to verify proper evidence handling</li>
                <li><strong className="text-gray-200">Integrity Verification:</strong> Check SHA-256 hash verification for evidence authenticity</li>
                <li><strong className="text-gray-200">Compliance Reports:</strong> Generate reports for legal and regulatory compliance</li>
                <li><strong className="text-gray-200">Audit Trail:</strong> All access is logged for security and accountability</li>
              </ul>
            </div>

            {/* Compliance Standards */}
            <div className="card border-2 border-primary-500/30 bg-primary-500/5">
              <h3 className="mt-0 text-primary-400 mb-4">Compliance Standards</h3>
              <p className="m-0 text-gray-300 leading-relaxed">
                EVIDEX complies with ISO/IEC 27037:2012 (Digital Evidence Handling),
                NIST SP 800-86 (Forensic Techniques), and Federal Rules of Evidence (FRE)
                requirements for digital evidence authentication and chain-of-custody documentation.
              </p>
            </div>
          </>
        )}
      </div>
    </Layout>
  );
};

export default AuditorDashboard;
