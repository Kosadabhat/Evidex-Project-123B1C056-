/**
 * Admin Dashboard
 *
 * Dashboard for administrators with system-wide management capabilities
 */

import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import Layout from '../components/Layout';
import { isAdmin } from '../utils/getUserRole';
import { listAlerts } from '../api/alerts.api';
import { listCases } from '../api/cases.api';
import { listEvidence } from '../api/evidence.api';
import type { Case } from '../types';

const AdminDashboard: React.FC = () => {
  const navigate = useNavigate();
  const [stats, setStats] = useState({
    totalAlerts: 0,
    unresolvedAlerts: 0,
    criticalAlerts: 0,
    totalCases: 0,
    openCases: 0,
    totalEvidence: 0
  });
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    // Redirect if not admin
    if (!isAdmin()) {
      navigate('/dashboard');
      return;
    }

    // Load dashboard statistics
    const loadStats = async () => {
      try {
        const [alertsData, casesData, evidenceData] = await Promise.all([
          listAlerts(),
          listCases(),
          listEvidence()
        ]);

        const unresolvedAlerts = alertsData.filter((a) => !a.resolved).length;
        const criticalAlerts = alertsData.filter(
          (a) => a.severity === 'CRITICAL' && !a.resolved
        ).length;
        const openCases = casesData.filter((c: Case) => c.status === 'OPEN').length;

        setStats({
          totalAlerts: alertsData.length,
          unresolvedAlerts,
          criticalAlerts,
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
          <h1 className="section-title">Admin Dashboard</h1>
        </div>

        <section className="role-brief role-brief-admin">
          <div className="role-brief-head">
            <div>
              <span className="role-label">Role Profile</span>
              <h2 className="role-identity-title">Control Plane: System Administrator</h2>
              <p className="role-identity-text">
                You coordinate platform-wide operations, security response, and governance decisions.
              </p>
            </div>
            <div className="role-signature">ADMIN / FULL GOVERNANCE</div>
          </div>

          <div className="role-brief-grid">
            <div className="role-brief-card">
              <h3>Permissions Checklist</h3>
              <ul className="role-checklist">
                <li>Manage alerts, alert rules, and incident linkage</li>
                <li>Create, assign, close, and archive cases</li>
                <li>Access all evidence and investigation views</li>
                <li>Approve policy changes and security operations</li>
              </ul>
            </div>
            <div className="role-brief-card">
              <h3>Operational Duties</h3>
              <ul className="role-checklist">
                <li>Triage unresolved high-risk alerts</li>
                <li>Balance case workload across investigators</li>
                <li>Monitor integrity, retention, and audit posture</li>
                <li>Validate response readiness before audits</li>
              </ul>
            </div>
            <div className="role-brief-card">
              <h3>Unique To This Role</h3>
              <ul className="role-unique-list">
                <li>Only role with direct alert resolution authority</li>
                <li>Only role that can archive completed cases</li>
                <li>Only role with full security policy governance controls</li>
              </ul>
            </div>
          </div>
        </section>

        {loading ? (
          <p className="text-gray-400">Syncing administrator telemetry...</p>
        ) : (
          <>
            {/* Critical Alerts Warning */}
            {stats.criticalAlerts > 0 && (
              <div className="alert-error mb-8 border-2 border-error">
                <div className="flex-1">
                  <strong>Priority:</strong> {stats.criticalAlerts} critical security
                  alert{stats.criticalAlerts !== 1 ? 's' : ''} require immediate attention!
                </div>
                <button
                  onClick={() => navigate('/alerts')}
                  className="btn-danger"
                >
                  View Alerts
                </button>
              </div>
            )}

            {/* Statistics Grid */}
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-12">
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
                <div className="stat-label">
                  Total Cases ({stats.openCases} open)
                </div>
              </div>

              <div className="stat-card border-2 border-warning/20">
                <div className="stat-number text-warning">
                  {stats.unresolvedAlerts}
                </div>
                <div className="stat-label">
                  Unresolved Alerts ({stats.totalAlerts} total)
                </div>
              </div>

              <div className={`stat-card border-2 ${stats.criticalAlerts > 0 ? 'border-error/50 bg-error/5' : 'border-success/20'}`}>
                <div className={`stat-number ${stats.criticalAlerts > 0 ? 'text-error' : 'text-success'}`}>
                  {stats.criticalAlerts}
                </div>
                <div className="stat-label">Critical Alerts</div>
              </div>
            </div>

            {/* Action Cards */}
            <h2 className="text-gray-200 mb-4 text-xl font-bold">Operator Workflows</h2>
            <div className="role-action-grid">
              <div
                onClick={() => navigate('/alerts')}
                className="role-action-card"
              >
                <span className="role-action-code">ALRT</span>
                <h3 className="role-action-title">Manage Security Alerts</h3>
                <p className="role-action-text">
                  Monitor and resolve system security alerts
                </p>
              </div>

              <div
                onClick={() => navigate('/cases')}
                className="role-action-card"
              >
                <span className="role-action-code">CASE</span>
                <h3 className="role-action-title">Create New Case</h3>
                <p className="role-action-text">
                  Start a new investigation case
                </p>
              </div>

              <div
                onClick={() => navigate('/evidence')}
                className="role-action-card"
              >
                <span className="role-action-code">EVID</span>
                <h3 className="role-action-title">View All Evidence</h3>
                <p className="role-action-text">
                  Browse and manage evidence files
                </p>
              </div>
            </div>
          </>
        )}
      </div>
    </Layout>
  );
};

export default AdminDashboard;
