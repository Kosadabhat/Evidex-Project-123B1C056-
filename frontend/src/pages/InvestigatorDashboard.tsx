/**
 * Investigator Dashboard
 *
 * Dashboard for investigators with evidence management and case access
 */

import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import Layout from '../components/Layout';
import { isInvestigator, isAdmin } from '../utils/getUserRole';
import { listCases } from '../api/cases.api';
import { listEvidence } from '../api/evidence.api';
import type { Case } from '../types';

const InvestigatorDashboard: React.FC = () => {
  const navigate = useNavigate();
  const [stats, setStats] = useState({
    totalCases: 0,
    openCases: 0,
    totalEvidence: 0
  });
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    // Redirect if not investigator or admin
    if (!isInvestigator() && !isAdmin()) {
      navigate('/dashboard');
      return;
    }

    // Load dashboard statistics
    const loadStats = async () => {
      try {
        const [casesData, evidenceData] = await Promise.all([
          listCases(),
          listEvidence()
        ]);

        const openCases = casesData.filter((c: Case) => c.status === 'OPEN').length;

        setStats({
          totalCases: casesData.length,
          openCases,
          totalEvidence: evidenceData.length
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
          <h1 className="section-title">Investigator Dashboard</h1>
        </div>

        <section className="role-brief role-brief-investigator">
          <div className="role-brief-head">
            <div>
              <span className="role-label">Role Profile</span>
              <h2 className="role-identity-title">Operations Console: Investigator</h2>
              <p className="role-identity-text">
                You run frontline evidence operations and maintain investigative momentum across assigned cases.
              </p>
            </div>
            <div className="role-signature">INVESTIGATOR / CHAIN EXECUTION</div>
          </div>

          <div className="role-brief-grid">
            <div className="role-brief-card">
              <h3>Permissions Checklist</h3>
              <ul className="role-checklist">
                <li>Upload and verify evidence integrity</li>
                <li>Access assigned cases with full case collaboration</li>
                <li>Add signed notes, comments, and task updates</li>
                <li>Generate evidence reports for investigations</li>
              </ul>
            </div>
            <div className="role-brief-card">
              <h3>Operational Duties</h3>
              <ul className="role-checklist">
                <li>Keep case timelines current and evidence-linked</li>
                <li>Document findings with signed analysis notes</li>
                <li>Escalate anomalies via incident workflow inputs</li>
                <li>Preserve chain-of-custody quality on every action</li>
              </ul>
            </div>
            <div className="role-brief-card">
              <h3>Unique To This Role</h3>
              <ul className="role-unique-list">
                <li>Primary role for evidence intake and triage</li>
                <li>Directly executes investigative task lifecycle</li>
                <li>Bridges raw evidence to case-level findings</li>
              </ul>
            </div>
          </div>
        </section>

        {loading ? (
          <p className="text-gray-400">Syncing investigator workload...</p>
        ) : (
          <>
            {/* Statistics Grid */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-12">
              <div className="stat-card border-2 border-primary-500/20">
                <div className="stat-number text-primary-400">
                  {stats.totalEvidence}
                </div>
                <div className="stat-label">Evidence Files</div>
              </div>

              <div className="stat-card border-2 border-success/20">
                <div className="stat-number text-success">
                  {stats.openCases}
                </div>
                <div className="stat-label">Open Cases</div>
              </div>

              <div className="stat-card border-2 border-dark-100">
                <div className="stat-number text-gray-400">
                  {stats.totalCases}
                </div>
                <div className="stat-label">Total Cases</div>
              </div>
            </div>

            {/* Quick Actions */}
            <h2 className="text-gray-200 mb-4 text-xl font-bold">Investigation Workflows</h2>
            <div className="role-action-grid mb-12">
              <div
                onClick={() => navigate('/evidence')}
                className="role-action-card"
              >
                <span className="role-action-code">INGEST</span>
                <h3 className="role-action-title">Upload Evidence</h3>
                <p className="role-action-text">
                  Submit new evidence files with encryption and hash verification
                </p>
              </div>

              <div
                onClick={() => navigate('/cases')}
                className="role-action-card"
              >
                <span className="role-action-code">CASE</span>
                <h3 className="role-action-title">View My Cases</h3>
                <p className="role-action-text">
                  Access assigned investigation cases
                </p>
              </div>

              <div
                onClick={() => navigate('/evidence')}
                className="role-action-card"
              >
                <span className="role-action-code">VERIFY</span>
                <h3 className="role-action-title">Verify Evidence</h3>
                <p className="role-action-text">
                  Check integrity and authenticity of evidence files
                </p>
              </div>
            </div>

            {/* Information Panel */}
            <div className="card border-2 border-primary-500/30 bg-primary-500/5">
              <h3 className="mt-0 text-primary-400 mb-4">Investigator Resources</h3>
              <ul className="mb-0 text-gray-300 leading-relaxed space-y-2">
                <li>All uploaded evidence is automatically encrypted with AES-256</li>
                <li>SHA-256 hash verification ensures evidence integrity</li>
                <li>Chain of custody is tracked automatically for all evidence</li>
                <li>Link evidence to cases for organized investigations</li>
                <li>Generate compliance reports for legal proceedings</li>
              </ul>
            </div>
          </>
        )}
      </div>
    </Layout>
  );
};

export default InvestigatorDashboard;
