/**
 * Security Alerts Page - EVIDEX
 *
 * View and manage security alerts (admin only):
 * - Brute force detection
 * - Mass evidence access
 * - Integrity failures
 * - Unauthorized access attempts
 */

import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/useAuth';
import { isAdmin } from '../utils/getUserRole';
import {
  createAlertRule,
  getAlertAnalytics,
  linkAlertToIncident,
  listAlerts,
  listAlertRules,
  resolveAlert
} from '../api/alerts.api';
import type {
  AlertAnalyticsResponse,
  AlertFilters,
  AlertRule,
  AlertRuleCreateRequest,
} from '../api/alerts.api';
import type { Alert, AlertSeverity } from '../types';
import Layout from '../components/Layout';

const Alerts: React.FC = () => {
  const navigate = useNavigate();
  const { logout } = useAuth();

  // State
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [resolvingIds, setResolvingIds] = useState<Set<string>>(new Set());
  const [linkingIds, setLinkingIds] = useState<Set<string>>(new Set());
  const [analytics, setAnalytics] = useState<AlertAnalyticsResponse | null>(null);
  const [rules, setRules] = useState<AlertRule[]>([]);
  const [analyticsDays, setAnalyticsDays] = useState(30);
  const [ruleForm, setRuleForm] = useState<AlertRuleCreateRequest>({
    name: '',
    description: '',
    alert_type: '',
    severity: '',
    keyword: '',
    min_occurrences: 2,
    window_minutes: 60,
    escalate_severity: 'HIGH',
    enabled: true,
  });
  const [incidentDraftByAlert, setIncidentDraftByAlert] = useState<Record<string, { reference: string; status: string; notes: string }>>({});

  // Filter state
  const [filterSeverity, setFilterSeverity] = useState<AlertSeverity | ''>('');
  const [filterResolved, setFilterResolved] = useState<'all' | 'true' | 'false'>('false');

  const userIsAdmin = isAdmin();

  /**
   * Load alerts with filters
   */
  const loadAlerts = useCallback(async () => {
    setIsLoading(true);
    setError(null);

    try {
      const filters: AlertFilters = {};

      if (filterSeverity) {
        filters.severity = filterSeverity;
      }

      if (filterResolved !== 'all') {
        filters.resolved = filterResolved === 'true';
      }

      const data = await listAlerts(filters);
      setAlerts(data);
    } catch (err: unknown) {
      console.error('Error loading alerts:', err);
      const error = err as { response?: { status: number } };
      if (error.response?.status === 401) {
        logout();
        navigate('/login');
      } else {
        setError('Failed to load alerts');
      }
    } finally {
      setIsLoading(false);
    }
  }, [filterSeverity, filterResolved, logout, navigate]);

  const loadAnalyticsAndRules = useCallback(async () => {
    try {
      const [analyticsData, ruleData] = await Promise.all([
        getAlertAnalytics(analyticsDays),
        listAlertRules(),
      ]);

      setAnalytics(analyticsData);
      setRules(ruleData);
    } catch (err: unknown) {
      console.error('Error loading analytics/rules:', err);
    }
  }, [analyticsDays]);

  // Redirect non-admins
  useEffect(() => {
    if (!userIsAdmin) {
      navigate('/dashboard');
    }
  }, [userIsAdmin, navigate]);

  // Load alerts on mount and filter change
  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  useEffect(() => {
    loadAnalyticsAndRules();
  }, [loadAnalyticsAndRules]);

  /**
   * Handle alert resolution
   */
  const handleResolve = async (alertId: string) => {
    setResolvingIds(prev => new Set(prev).add(alertId));
    setError(null);
    setSuccess(null);

    try {
      await resolveAlert(alertId);
      setSuccess('Alert resolved successfully');

      // Reload alerts
      await loadAlerts();
      await loadAnalyticsAndRules();
    } catch (err: unknown) {
      console.error('Error resolving alert:', err);
      const error = err as { response?: { status: number } };
      if (error.response?.status === 401) {
        logout();
        navigate('/login');
      } else if (error.response?.status === 400) {
        setError('Alert is already resolved');
      } else {
        setError('Failed to resolve alert');
      }
    } finally {
      setResolvingIds(prev => {
        const newSet = new Set(prev);
        newSet.delete(alertId);
        return newSet;
      });
    }
  };

  const handleCreateRule = async () => {
    if (!ruleForm.name.trim()) {
      setError('Rule name is required');
      return;
    }

    try {
      await createAlertRule({
        ...ruleForm,
        name: ruleForm.name.trim(),
        description: ruleForm.description?.trim() || undefined,
        alert_type: ruleForm.alert_type?.trim() || undefined,
        severity: ruleForm.severity?.trim() || undefined,
        keyword: ruleForm.keyword?.trim() || undefined,
      });

      setRuleForm({
        name: '',
        description: '',
        alert_type: '',
        severity: '',
        keyword: '',
        min_occurrences: 2,
        window_minutes: 60,
        escalate_severity: 'HIGH',
        enabled: true,
      });
      setSuccess('Custom alert rule created');
      await loadAnalyticsAndRules();
    } catch (err: unknown) {
      console.error('Error creating alert rule:', err);
      setError('Failed to create alert rule');
    }
  };

  const handleLinkIncident = async (alertId: string) => {
    const draft = incidentDraftByAlert[alertId] || { reference: '', status: 'OPEN', notes: '' };
    if (!draft.reference.trim()) {
      setError('Incident reference is required');
      return;
    }

    setLinkingIds(prev => new Set(prev).add(alertId));
    try {
      await linkAlertToIncident(alertId, {
        incident_reference: draft.reference.trim(),
        incident_status: draft.status.trim() || 'OPEN',
        notes: draft.notes.trim() || undefined,
      });

      setSuccess('Alert linked to incident successfully');
      await loadAlerts();
      await loadAnalyticsAndRules();
    } catch (err: unknown) {
      console.error('Error linking incident:', err);
      setError('Failed to link alert to incident');
    } finally {
      setLinkingIds(prev => {
        const newSet = new Set(prev);
        newSet.delete(alertId);
        return newSet;
      });
    }
  };

  /**
   * Format date
   */
  const formatDate = (dateString: string): string => {
    const date = new Date(dateString);
    return date.toLocaleString();
  };

  /**
   * Get severity badge class
   */
  const getSeverityBadgeClass = (severity: string): string => {
    switch (severity) {
      case 'LOW': return 'badge-success';
      case 'MEDIUM': return 'badge-warning';
      case 'HIGH': return 'badge bg-orange-500/20 text-orange-400 border border-orange-500/30';
      case 'CRITICAL': return 'badge-error';
      default: return 'badge bg-dark-200 text-gray-400';
    }
  };

  /**
   * Get status badge class
   */
  const getStatusBadgeClass = (resolved: boolean): string => {
    return resolved ? 'badge-success' : 'badge-warning';
  };

  /**
   * Get severity border class
   */
  const getSeverityBorderClass = (severity: string): string => {
    switch (severity) {
      case 'LOW': return 'border-l-success';
      case 'MEDIUM': return 'border-l-warning';
      case 'HIGH': return 'border-l-orange-500';
      case 'CRITICAL': return 'border-l-error';
      default: return 'border-l-dark-100';
    }
  };

  if (!userIsAdmin) {
    return null;
  }

  return (
    <Layout>
      <div className="max-w-7xl mx-auto p-8">
        {/* Header */}
        <div className="section-header">
          <h1 className="section-title m-0">Security Alerts</h1>
          <p className="mt-3 mb-0 text-gray-400">
            Monitor and respond to security events
          </p>
        </div>

        {/* Success Message */}
        {success && (
          <div className="alert-success mb-6">
            {success}
          </div>
        )}

        {/* Error Message */}
        {error && (
          <div className="alert-error mb-6">
            {error}
          </div>
        )}

        {/* Filters */}
        <div className="card mb-8 border-2 border-dark-50">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div>
              <label className="block mb-2 font-bold text-sm text-gray-300">
                Severity
              </label>
              <select
                value={filterSeverity}
                onChange={(e) => setFilterSeverity(e.target.value as AlertSeverity | '')}
                className="input-field"
              >
                <option value="">All Severities</option>
                <option value="LOW">Low</option>
                <option value="MEDIUM">Medium</option>
                <option value="HIGH">High</option>
                <option value="CRITICAL">Critical</option>
              </select>
            </div>

            <div>
              <label className="block mb-2 font-bold text-sm text-gray-300">
                Status
              </label>
              <select
                value={filterResolved}
                onChange={(e) => setFilterResolved(e.target.value as 'all' | 'true' | 'false')}
                className="input-field"
              >
                <option value="false">Unresolved Only</option>
                <option value="true">Resolved Only</option>
                <option value="all">All Alerts</option>
              </select>
            </div>

            <div className="flex items-end">
              <button
                onClick={loadAlerts}
                disabled={isLoading}
                className={isLoading ? 'btn-secondary btn-disabled w-full' : 'btn-secondary w-full'}
              >
                {isLoading ? 'Loading...' : '↻ Refresh'}
              </button>
            </div>
          </div>
        </div>

        {/* Analytics Dashboard */}
        {analytics && (
          <div className="card mb-8 border-2 border-primary-500/20">
            <div className="flex flex-wrap justify-between gap-3 mb-4 items-end">
              <h2 className="m-0 text-gray-200">Alert Analytics</h2>
              <div className="flex gap-2 items-end">
                <div>
                  <label className="block mb-1 text-xs font-bold text-gray-400">Days</label>
                  <input
                    type="number"
                    min={1}
                    max={365}
                    value={analyticsDays}
                    onChange={(e) => setAnalyticsDays(Number(e.target.value) || 30)}
                    className="input-field"
                  />
                </div>
                <button onClick={loadAnalyticsAndRules} className="btn-secondary">Refresh Analytics</button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-5">
              <div className="stat-card border border-dark-100">
                <div className="stat-number text-primary-400">{analytics.total_alerts}</div>
                <div className="stat-label">Total Alerts</div>
              </div>
              <div className="stat-card border border-warning/30">
                <div className="stat-number text-warning">{analytics.open_alerts}</div>
                <div className="stat-label">Open Alerts</div>
              </div>
              <div className="stat-card border border-success/30">
                <div className="stat-number text-success">{analytics.resolved_alerts}</div>
                <div className="stat-label">Resolved Alerts</div>
              </div>
              <div className="stat-card border border-primary-500/30">
                <div className="stat-number text-primary-400">{analytics.avg_resolution_hours ?? 0}</div>
                <div className="stat-label">Avg Resolution (h)</div>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="p-3 border border-dark-100 rounded-lg bg-dark-100/30">
                <h3 className="m-0 mb-2 text-gray-200 text-base">By Severity</h3>
                <div className="text-sm text-gray-300 space-y-1">
                  {Object.entries(analytics.by_severity).map(([severity, count]) => (
                    <div key={severity} className="flex justify-between">
                      <span>{severity}</span>
                      <strong>{count}</strong>
                    </div>
                  ))}
                </div>
              </div>
              <div className="p-3 border border-dark-100 rounded-lg bg-dark-100/30">
                <h3 className="m-0 mb-2 text-gray-200 text-base">Top Alert Types</h3>
                <div className="text-sm text-gray-300 space-y-1">
                  {analytics.top_types.length === 0 && <div>No alert type data in range.</div>}
                  {analytics.top_types.map((alertType) => (
                    <div key={alertType} className="flex justify-between">
                      <span>{alertType}</span>
                      <strong>{analytics.by_type[alertType] || 0}</strong>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Custom Rules */}
        <div className="card mb-8 border-2 border-warning/20">
          <h2 className="m-0 mb-4 text-gray-200">Custom Alert Rules</h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mb-4">
            <input
              value={ruleForm.name}
              onChange={(e) => setRuleForm((prev) => ({ ...prev, name: e.target.value }))}
              className="input-field"
              placeholder="Rule name"
            />
            <input
              value={ruleForm.alert_type}
              onChange={(e) => setRuleForm((prev) => ({ ...prev, alert_type: e.target.value }))}
              className="input-field"
              placeholder="Alert type (optional)"
            />
            <input
              value={ruleForm.keyword}
              onChange={(e) => setRuleForm((prev) => ({ ...prev, keyword: e.target.value }))}
              className="input-field"
              placeholder="Keyword (optional)"
            />
            <input
              type="number"
              min={1}
              value={ruleForm.min_occurrences}
              onChange={(e) => setRuleForm((prev) => ({ ...prev, min_occurrences: Number(e.target.value) || 1 }))}
              className="input-field"
              placeholder="Min occurrences"
            />
            <input
              type="number"
              min={1}
              value={ruleForm.window_minutes}
              onChange={(e) => setRuleForm((prev) => ({ ...prev, window_minutes: Number(e.target.value) || 60 }))}
              className="input-field"
              placeholder="Window minutes"
            />
            <select
              value={ruleForm.escalate_severity}
              onChange={(e) => setRuleForm((prev) => ({ ...prev, escalate_severity: e.target.value as AlertSeverity }))}
              className="input-field"
            >
              <option value="LOW">Escalate LOW</option>
              <option value="MEDIUM">Escalate MEDIUM</option>
              <option value="HIGH">Escalate HIGH</option>
              <option value="CRITICAL">Escalate CRITICAL</option>
            </select>
          </div>
          <textarea
            value={ruleForm.description}
            onChange={(e) => setRuleForm((prev) => ({ ...prev, description: e.target.value }))}
            className="input-field mb-3"
            rows={2}
            placeholder="Rule description (optional)"
          />
          <button onClick={handleCreateRule} className="btn-warning">Create Rule</button>

          <div className="mt-5 space-y-2">
            {rules.length === 0 && <div className="text-sm text-gray-400">No custom rules defined yet.</div>}
            {rules.map((rule) => (
              <div key={rule.id} className="p-3 rounded-lg border border-dark-100 bg-dark-100/30 text-sm text-gray-300">
                <div className="flex justify-between gap-3 flex-wrap">
                  <strong className="text-gray-200">{rule.name}</strong>
                  <span>{rule.enabled ? 'ENABLED' : 'DISABLED'} | Escalate: {rule.escalate_severity}</span>
                </div>
                <div>Type: {rule.alert_type || 'ANY'} | Severity: {rule.severity || 'ANY'} | Keyword: {rule.keyword || '-'}</div>
                <div>Threshold: {rule.min_occurrences} events in {rule.window_minutes} minutes</div>
              </div>
            ))}
          </div>
        </div>

        {/* Alerts List */}
        {isLoading ? (
          <div className="text-center py-12 text-gray-400">
            Loading alerts...
          </div>
        ) : alerts.length === 0 ? (
          <div className="text-center py-16 card text-gray-400">
            No alerts found matching your filters.
          </div>
        ) : (
          <div className="grid gap-6">
            {alerts.map((alert) => {
              const isResolving = resolvingIds.has(alert.id);

              return (
                <div
                  key={alert.id}
                  className={`card border-l-4 ${getSeverityBorderClass(alert.severity)} shadow-card-md hover:shadow-card-lg transition-all duration-300`}
                >
                  <div className="flex justify-between items-start mb-4">
                    <div className="flex-1">
                      <div className="flex gap-3 mb-3 items-center flex-wrap">
                        <span className={getSeverityBadgeClass(alert.severity)}>
                          {alert.severity}
                        </span>
                        <span className={getStatusBadgeClass(alert.resolved)}>
                          {alert.resolved ? 'RESOLVED' : 'OPEN'}
                        </span>
                        <span className="text-gray-500 text-sm">
                          {alert.alert_type}
                        </span>
                      </div>
                      <h3 className="m-0 mb-3 text-gray-200 text-lg font-semibold">
                        {alert.description}
                      </h3>
                      <div className="text-sm text-gray-500 space-y-1">
                        <div>Created: <span className="text-gray-400">{formatDate(alert.created_at)}</span></div>
                        {alert.resolved_at && <div>Resolved: <span className="text-gray-400">{formatDate(alert.resolved_at)}</span></div>}
                        {alert.incident_link && (
                          <div>
                            Incident: <span className="text-gray-300">{alert.incident_link.incident_reference}</span> ({alert.incident_link.incident_status})
                          </div>
                        )}
                      </div>
                    </div>

                    {!alert.resolved && (
                      <button
                        onClick={() => handleResolve(alert.id)}
                        disabled={isResolving}
                        className={isResolving ? 'btn-success btn-disabled ml-4' : 'btn-success ml-4'}
                      >
                        {isResolving ? 'Resolving...' : 'Resolve'}
                      </button>
                    )}
                  </div>

                  <div className="mt-4 p-3 border border-dark-100 rounded-lg bg-dark-100/20">
                    <div className="text-sm text-gray-300 mb-2 font-semibold">Incident Linkage</div>
                    <div className="grid grid-cols-1 md:grid-cols-4 gap-2">
                      <input
                        value={incidentDraftByAlert[alert.id]?.reference || alert.incident_link?.incident_reference || ''}
                        onChange={(e) => setIncidentDraftByAlert((prev) => ({
                          ...prev,
                          [alert.id]: {
                            reference: e.target.value,
                            status: prev[alert.id]?.status || alert.incident_link?.incident_status || 'OPEN',
                            notes: prev[alert.id]?.notes || '',
                          },
                        }))}
                        className="input-field"
                        placeholder="Incident reference"
                      />
                      <select
                        value={incidentDraftByAlert[alert.id]?.status || alert.incident_link?.incident_status || 'OPEN'}
                        onChange={(e) => setIncidentDraftByAlert((prev) => ({
                          ...prev,
                          [alert.id]: {
                            reference: prev[alert.id]?.reference || alert.incident_link?.incident_reference || '',
                            status: e.target.value,
                            notes: prev[alert.id]?.notes || '',
                          },
                        }))}
                        className="input-field"
                      >
                        <option value="OPEN">OPEN</option>
                        <option value="INVESTIGATING">INVESTIGATING</option>
                        <option value="CONTAINED">CONTAINED</option>
                        <option value="CLOSED">CLOSED</option>
                      </select>
                      <input
                        value={incidentDraftByAlert[alert.id]?.notes || ''}
                        onChange={(e) => setIncidentDraftByAlert((prev) => ({
                          ...prev,
                          [alert.id]: {
                            reference: prev[alert.id]?.reference || alert.incident_link?.incident_reference || '',
                            status: prev[alert.id]?.status || alert.incident_link?.incident_status || 'OPEN',
                            notes: e.target.value,
                          },
                        }))}
                        className="input-field"
                        placeholder="Incident notes"
                      />
                      <button
                        onClick={() => handleLinkIncident(alert.id)}
                        disabled={linkingIds.has(alert.id)}
                        className={linkingIds.has(alert.id) ? 'btn-secondary btn-disabled' : 'btn-secondary'}
                      >
                        {linkingIds.has(alert.id) ? 'Linking...' : (alert.incident_link ? 'Update Link' : 'Link Incident')}
                      </button>
                    </div>
                  </div>

                </div>
              );
            })}
          </div>
        )}
      </div>
    </Layout>
  );
};

export default Alerts;
