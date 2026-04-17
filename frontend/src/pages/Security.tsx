/**
 * Security Settings Page - EVIDEX
 *
 * Manage MFA setup, verification, and disable flows.
 */

import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import Layout from '../components/Layout';
import { useAuth } from '../auth/useAuth';
import {
  adminRecoverUserMfa,
  changePassword,
  disableMfa,
  enableMfa,
  generateMfaBackupCodes,
  getAllUsers,
  getMfaStatus,
  logoutAllSessions,
  logoutSession,
  type AdminUserRecord,
  setupMfa,
  verifyMfa,
  type MfaSetupResponse,
  type MfaStatusResponse,
} from '../api/auth.api';
import {
  approveManagedPolicyChangeRequest,
  backfillHashMigration,
  createManagedPolicyChangeRequest,
  finalizeHashMigration,
  getHashMigrationStatus,
  getHighRiskUsers,
  getManagedPolicySnapshot,
  getRiskPolicy,
  rollbackHashMigration,
  listManagedPolicyChangeRequests,
  listManagedPolicyVersions,
  rejectManagedPolicyChangeRequest,
  startHashMigration,
  updateRiskPolicy,
  type HashMigrationStatus,
  type ManagedPolicyChangeRequest,
  type ManagedPolicyName,
  type ManagedPolicySnapshot,
  type ManagedPolicyVersion,
  type RiskScoreExplanation,
} from '../api/zeroTrust.api';
import { isAdmin } from '../utils/getUserRole';

const POLICY_EDITABLE_KEYS = [
  'low_threshold',
  'medium_threshold',
  'high_threshold',
  'normal_download_actions_24h',
  'peer_deviation_multiplier',
  'burst_access_threshold_1h',
] as const;

const MANAGED_POLICY_KEYS: Record<ManagedPolicyName, string[]> = {
  RETENTION_POLICY: [
    'default_days',
    'min_days',
    'max_days',
    'archive_grace_days',
    'enforcement_batch_size',
    'deletion_min_approvals',
  ],
  ALERTING_POLICY: [
    'brute_force_threshold',
    'brute_force_window_minutes',
    'mass_access_threshold',
    'mass_access_window_minutes',
  ],
};

type ApiError = {
  response?: {
    status?: number;
    data?: {
      detail?: unknown;
    };
  };
};

const parseError = (err: unknown, fallback: string): string => {
  const apiError = err as ApiError;
  const detail = apiError.response?.data?.detail;
  if (typeof detail === 'string') {
    return detail;
  }
  return fallback;
};

const Security: React.FC = () => {
  const navigate = useNavigate();
  const { logout } = useAuth();

  const [status, setStatus] = useState<MfaStatusResponse | null>(null);
  const [setupData, setSetupData] = useState<MfaSetupResponse | null>(null);
  const [backupCodes, setBackupCodes] = useState<string[]>([]);
  const [adminUsers, setAdminUsers] = useState<AdminUserRecord[]>([]);
  const [selectedUserId, setSelectedUserId] = useState('');
  const [recoveryReason, setRecoveryReason] = useState('');
  const [revokeTargetSessions, setRevokeTargetSessions] = useState(true);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [code, setCode] = useState('');
  const [highRiskUsers, setHighRiskUsers] = useState<RiskScoreExplanation[]>([]);
  const [riskPolicy, setRiskPolicy] = useState<Record<string, number>>({});
  const [policyDraft, setPolicyDraft] = useState<Record<string, string>>({});
  const [riskThresholdFilter, setRiskThresholdFilter] = useState('50');
  const [riskPanelLoading, setRiskPanelLoading] = useState(false);
  const [managedPolicyName, setManagedPolicyName] = useState<ManagedPolicyName>('RETENTION_POLICY');
  const [managedPolicySnapshot, setManagedPolicySnapshot] = useState<ManagedPolicySnapshot | null>(null);
  const [managedPolicyVersions, setManagedPolicyVersions] = useState<ManagedPolicyVersion[]>([]);
  const [managedPolicyRequests, setManagedPolicyRequests] = useState<ManagedPolicyChangeRequest[]>([]);
  const [managedPolicyDraft, setManagedPolicyDraft] = useState<Record<string, string>>({});
  const [managedPolicyReason, setManagedPolicyReason] = useState('');
  const [managedPolicyReviewNote, setManagedPolicyReviewNote] = useState('');
  const [managedPolicyLoading, setManagedPolicyLoading] = useState(false);
  const [hashMigrationStatus, setHashMigrationStatus] = useState<HashMigrationStatus | null>(null);
  const [hashMigrationAlgorithm, setHashMigrationAlgorithm] = useState('sha512_v2');
  const [hashBackfillLimit, setHashBackfillLimit] = useState('250');
  const [hashMigrationLoading, setHashMigrationLoading] = useState(false);
  const [isLoading, setIsLoading] = useState(true);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const userIsAdmin = isAdmin();

  const handleUnauthorized = useCallback(() => {
    logout();
    navigate('/login');
  }, [logout, navigate]);

  const loadStatus = useCallback(async () => {
    setIsLoading(true);
    setError(null);

    try {
      const data = await getMfaStatus();
      setStatus(data);
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to load MFA status'));
    } finally {
      setIsLoading(false);
    }
  }, [handleUnauthorized]);

  useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  useEffect(() => {
    const loadUsers = async () => {
      if (!userIsAdmin) {
        return;
      }

      try {
        const users = await getAllUsers();
        setAdminUsers(users);
      } catch (err: unknown) {
        console.warn('Failed to load admin user list for MFA recovery', err);
      }
    };

    loadUsers();
  }, [userIsAdmin]);

  const loadInsiderRiskData = useCallback(async () => {
    if (!userIsAdmin) {
      return;
    }

    setRiskPanelLoading(true);
    try {
      const threshold = Number(riskThresholdFilter);
      const [riskUsers, policyResponse] = await Promise.all([
        getHighRiskUsers(Number.isFinite(threshold) ? threshold : undefined),
        getRiskPolicy(),
      ]);

      setHighRiskUsers(riskUsers);
      setRiskPolicy(policyResponse.policy);
      setPolicyDraft((prev) => {
        const next = { ...prev };
        for (const key of POLICY_EDITABLE_KEYS) {
          if (!(key in next) || next[key] === '') {
            next[key] = String(policyResponse.policy[key] ?? '');
          }
        }
        return next;
      });
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to load insider-risk analytics'));
    } finally {
      setRiskPanelLoading(false);
    }
  }, [handleUnauthorized, riskThresholdFilter, userIsAdmin]);

  useEffect(() => {
    loadInsiderRiskData();
  }, [loadInsiderRiskData]);

  const loadManagedPolicyData = useCallback(async () => {
    if (!userIsAdmin) {
      return;
    }

    setManagedPolicyLoading(true);
    try {
      const [snapshot, versions, requests] = await Promise.all([
        getManagedPolicySnapshot(managedPolicyName),
        listManagedPolicyVersions(managedPolicyName),
        listManagedPolicyChangeRequests(managedPolicyName),
      ]);

      setManagedPolicySnapshot(snapshot);
      setManagedPolicyVersions(versions);
      setManagedPolicyRequests(requests);

      setManagedPolicyDraft((prev) => {
        const next = { ...prev };
        for (const key of MANAGED_POLICY_KEYS[managedPolicyName]) {
          if (!(key in next) || next[key] === '') {
            next[key] = String(snapshot.payload[key] ?? '');
          }
        }
        return next;
      });
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to load managed policy data'));
    } finally {
      setManagedPolicyLoading(false);
    }
  }, [handleUnauthorized, managedPolicyName, userIsAdmin]);

  useEffect(() => {
    loadManagedPolicyData();
  }, [loadManagedPolicyData]);

  const loadHashMigrationData = useCallback(async () => {
    if (!userIsAdmin) {
      return;
    }

    setHashMigrationLoading(true);
    try {
      const status = await getHashMigrationStatus();
      setHashMigrationStatus(status);

      setHashMigrationAlgorithm((prev) => {
        if (status.enabled) {
          return status.migration_algorithm;
        }
        if (status.current_algorithm === prev) {
          return status.supported_algorithms.find((algo) => algo !== status.current_algorithm) ?? prev;
        }
        return prev;
      });
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to load hash migration status'));
    } finally {
      setHashMigrationLoading(false);
    }
  }, [handleUnauthorized, userIsAdmin]);

  useEffect(() => {
    loadHashMigrationData();
  }, [loadHashMigrationData]);

  const onSetup = async (forceRotate = false) => {
    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      const response = await setupMfa(forceRotate);
      setSetupData(response);
      setStatus({ configured: true, enabled: response.enabled });
      setSuccess(forceRotate ? 'MFA secret rotated. Re-enable using a fresh code.' : 'MFA secret generated. Enter a code to enable MFA.');
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to setup MFA'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const onEnable = async () => {
    if (!code.trim()) {
      setError('Enter a valid authenticator code first.');
      return;
    }

    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      const response = await enableMfa(code.trim());
      setStatus(response);
      setCode('');
      setSuccess('MFA enabled successfully.');
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to enable MFA'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const onVerify = async () => {
    if (!code.trim()) {
      setError('Enter a valid authenticator code first.');
      return;
    }

    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      await verifyMfa(code.trim());
      setCode('');
      setSuccess('MFA code verified successfully.');
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to verify MFA code'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const onDisable = async () => {
    if (!code.trim()) {
      setError('Enter your current authenticator code to disable MFA.');
      return;
    }

    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      const response = await disableMfa(code.trim());
      setStatus(response);
      setCode('');
      setSuccess('MFA disabled for this account.');
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to disable MFA'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const onGenerateBackupCodes = async () => {
    if (!code.trim()) {
      setError('Enter a valid MFA code to generate backup codes.');
      return;
    }

    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      const response = await generateMfaBackupCodes(code.trim());
      setBackupCodes(response.codes);
      setCode('');
      setSuccess('Backup codes generated. Store them securely; they are shown only once.');
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to generate backup codes'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const onChangePassword = async () => {
    if (!currentPassword || !newPassword || !confirmNewPassword) {
      setError('Fill in current, new, and confirmation password fields.');
      return;
    }
    if (newPassword.length < 12) {
      setError('New password must be at least 12 characters long.');
      return;
    }

    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      const result = await changePassword({
        current_password: currentPassword,
        new_password: newPassword,
        confirm_password: confirmNewPassword,
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmNewPassword('');
      setSuccess(`${result.message}. Rotation window: ${result.rotation_window_days} days.`);
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to change password'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const onLogoutAllSessions = async () => {
    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      await logoutAllSessions();
      logout();
      navigate('/login');
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to revoke all sessions'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const onLogoutCurrentSession = async () => {
    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      await logoutSession();
      logout();
      navigate('/login');
    } catch (err: unknown) {
      // If API call fails, still perform local logout as fallback.
      console.warn('Logout endpoint failed, continuing with local logout.', err);
      logout();
      navigate('/login');
    } finally {
      setIsSubmitting(false);
    }
  };

  const onAdminRecover = async () => {
    if (!selectedUserId) {
      setError('Select a target user for admin MFA recovery.');
      return;
    }
    if (recoveryReason.trim().length < 8) {
      setError('Provide a recovery reason of at least 8 characters.');
      return;
    }

    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      const result = await adminRecoverUserMfa(
        selectedUserId,
        recoveryReason.trim(),
        revokeTargetSessions
      );
      setSuccess(
        `Admin recovery completed for user ${result.target_user_id}. ` +
        `MFA previously enabled: ${result.mfa_was_enabled ? 'yes' : 'no'}. ` +
        `Backup codes cleared: ${result.backup_codes_cleared}.`
      );
      setRecoveryReason('');
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to perform admin MFA recovery'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const onSaveRiskPolicy = async () => {
    const updates: Record<string, number> = {};
    for (const key of POLICY_EDITABLE_KEYS) {
      const raw = policyDraft[key]?.trim();
      if (!raw) {
        continue;
      }
      const parsed = Number(raw);
      if (!Number.isFinite(parsed)) {
        setError(`Policy value for ${key} must be numeric.`);
        return;
      }
      updates[key] = parsed;
    }

    if (Object.keys(updates).length === 0) {
      setError('Provide at least one policy value to update.');
      return;
    }

    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      const result = await updateRiskPolicy(updates);
      setRiskPolicy(result.policy);
      setSuccess(
        `Insider-risk policy updated${result.changed_keys?.length ? ` (${result.changed_keys.join(', ')})` : ''}.`
      );
      await loadInsiderRiskData();
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to update insider-risk policy'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const onSubmitManagedPolicyRequest = async () => {
    const keys = MANAGED_POLICY_KEYS[managedPolicyName];
    const updates: Record<string, number> = {};

    for (const key of keys) {
      const raw = managedPolicyDraft[key]?.trim();
      if (!raw) {
        continue;
      }
      const parsed = Number(raw);
      if (!Number.isFinite(parsed)) {
        setError(`Managed policy value for ${key} must be numeric.`);
        return;
      }
      updates[key] = parsed;
    }

    if (Object.keys(updates).length === 0) {
      setError('Provide at least one managed policy value before submitting a request.');
      return;
    }

    if (managedPolicyReason.trim().length < 8) {
      setError('Provide a policy change reason of at least 8 characters.');
      return;
    }

    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      const requestRecord = await createManagedPolicyChangeRequest(
        managedPolicyName,
        updates,
        managedPolicyReason.trim(),
      );
      setManagedPolicyReason('');
      setSuccess(
        `Policy request submitted (${requestRecord.policy_name}) with status ${requestRecord.status}.`,
      );
      await loadManagedPolicyData();
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to submit policy change request'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const onApproveManagedPolicyRequest = async (requestId: string) => {
    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      const result = await approveManagedPolicyChangeRequest(
        requestId,
        managedPolicyReviewNote.trim() || undefined,
      );
      setManagedPolicyReviewNote('');
      setSuccess(
        `Policy request approved. ${result.version.policy_name} is now version ${result.version.version_number}.`,
      );
      await loadManagedPolicyData();
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to approve policy change request'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const onRejectManagedPolicyRequest = async (requestId: string) => {
    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      const result = await rejectManagedPolicyChangeRequest(
        requestId,
        managedPolicyReviewNote.trim() || undefined,
      );
      setManagedPolicyReviewNote('');
      setSuccess(`Policy request rejected (${result.policy_name}).`);
      await loadManagedPolicyData();
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to reject policy change request'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const onStartHashMigration = async () => {
    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      const next = await startHashMigration(hashMigrationAlgorithm);
      setHashMigrationStatus(next);
      setSuccess(`Dual-hash migration started using ${next.migration_algorithm}.`);
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to start hash migration'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const onRunHashBackfill = async () => {
    const parsedLimit = Number(hashBackfillLimit);
    if (!Number.isFinite(parsedLimit) || parsedLimit < 1 || parsedLimit > 2000) {
      setError('Backfill batch size must be between 1 and 2000.');
      return;
    }

    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      const result = await backfillHashMigration(parsedLimit);
      setHashMigrationStatus(result.status);
      setSuccess(
        `Backfill complete: processed ${result.processed}, stored ${result.stored}, failed ${result.failed}.`,
      );
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to execute hash backfill'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const onFinalizeHashMigration = async () => {
    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      const next = await finalizeHashMigration();
      setHashMigrationStatus(next);
      setSuccess(`Hash migration finalized. Active algorithm is now ${next.current_algorithm}.`);
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to finalize hash migration'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const onRollbackHashMigration = async () => {
    setIsSubmitting(true);
    setError(null);
    setSuccess(null);

    try {
      const next = await rollbackHashMigration();
      setHashMigrationStatus(next);
      setSuccess('Dual-hash migration mode has been disabled.');
    } catch (err: unknown) {
      const apiError = err as ApiError;
      if (apiError.response?.status === 401) {
        handleUnauthorized();
        return;
      }
      setError(parseError(err, 'Failed to rollback hash migration'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const selectableHashAlgorithms = (hashMigrationStatus?.supported_algorithms ?? [hashMigrationAlgorithm]).filter(
    (algorithm) => hashMigrationStatus?.enabled || algorithm !== hashMigrationStatus?.current_algorithm,
  );

  return (
    <Layout>
      <div className="max-w-5xl mx-auto p-8">
        <div className="section-header">
          <h1 className="section-title m-0">Security Settings</h1>
          <p className="mt-3 mb-0 text-gray-400">
            Configure multi-factor authentication for your account.
          </p>
        </div>

        {error && <div className="alert-error mb-6">{error}</div>}
        {success && <div className="alert-success mb-6">{success}</div>}

        {isLoading ? (
          <div className="card text-gray-400">Loading security settings...</div>
        ) : (
          <>
            <div className="card border-2 border-primary-500/20 mb-8">
              <h2 className="mt-0 mb-4 text-gray-200">MFA Status</h2>
              <div className="text-sm text-gray-300 space-y-2">
                <div>
                  Configured: <strong>{status?.configured ? 'Yes' : 'No'}</strong>
                </div>
                <div>
                  Enabled: <strong>{status?.enabled ? 'Yes' : 'No'}</strong>
                </div>
              </div>
              <div className="flex flex-wrap gap-3 mt-6">
                <button onClick={() => onSetup(false)} disabled={isSubmitting} className={isSubmitting ? 'btn-primary btn-disabled' : 'btn-primary'}>
                  Setup MFA
                </button>
                {status?.enabled && (
                  <button onClick={() => onSetup(true)} disabled={isSubmitting} className={isSubmitting ? 'btn-secondary btn-disabled' : 'btn-secondary'}>
                    Rotate Secret
                  </button>
                )}
              </div>
            </div>

            {setupData && (
              <div className="card border-2 border-warning/30 mb-8">
                <h2 className="mt-0 mb-4 text-gray-200">Authenticator Setup</h2>
                <p className="text-gray-400 text-sm mb-4">
                  Add this secret to your authenticator app, then enter a valid code to enable MFA.
                </p>
                <div className="space-y-4 text-sm">
                  <div>
                    <strong className="text-gray-300 block mb-2">Secret</strong>
                    <code className="block p-3 bg-dark-200 rounded text-primary-300 break-all">{setupData.secret}</code>
                  </div>
                  <div>
                    <strong className="text-gray-300 block mb-2">Provisioning URI</strong>
                    <textarea
                      readOnly
                      value={setupData.provisioning_uri}
                      rows={3}
                      className="input-field"
                    />
                  </div>
                </div>
              </div>
            )}

            <div className="card border-2 border-success/20">
              <h2 className="mt-0 mb-4 text-gray-200">MFA Actions</h2>
              <div className="flex flex-col gap-3 mb-5">
                <label htmlFor="mfa-code" className="text-gray-300 text-sm font-semibold">Authenticator Code</label>
                <input
                  id="mfa-code"
                  type="text"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  placeholder="6-digit code"
                  disabled={isSubmitting}
                  className="input-field"
                />
              </div>

              <div className="flex flex-wrap gap-3">
                {!status?.enabled && (
                  <button onClick={onEnable} disabled={isSubmitting} className={isSubmitting ? 'btn-success btn-disabled' : 'btn-success'}>
                    Enable MFA
                  </button>
                )}
                {status?.enabled && (
                  <>
                    <button onClick={onVerify} disabled={isSubmitting} className={isSubmitting ? 'btn-secondary btn-disabled' : 'btn-secondary'}>
                      Verify Code
                    </button>
                    <button onClick={onGenerateBackupCodes} disabled={isSubmitting} className={isSubmitting ? 'btn-primary btn-disabled' : 'btn-primary'}>
                      Generate Backup Codes
                    </button>
                    <button onClick={onDisable} disabled={isSubmitting} className={isSubmitting ? 'btn-danger btn-disabled' : 'btn-danger'}>
                      Disable MFA
                    </button>
                  </>
                )}
              </div>

              {backupCodes.length > 0 && (
                <div className="mt-6 p-4 rounded-lg border border-warning/30 bg-warning/10">
                  <h3 className="m-0 mb-3 text-warning">Recovery Backup Codes</h3>
                  <p className="text-sm text-gray-300 mt-0 mb-4">
                    Save these codes securely. Each code can be used once at login when you cannot access your authenticator app.
                  </p>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
                    {backupCodes.map((backupCode) => (
                      <code key={backupCode} className="block p-2 text-center bg-dark-200 text-primary-300 rounded">
                        {backupCode}
                      </code>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="card border-2 border-error/20 mt-8">
              <h2 className="mt-0 mb-4 text-gray-200">Password Rotation</h2>
              <p className="text-sm text-gray-400 mb-5">
                Change your password regularly. Recent passwords cannot be reused.
              </p>
              <div className="grid gap-4 md:grid-cols-3 mb-4">
                <div>
                  <label className="block mb-2 font-bold text-sm text-gray-300">Current Password</label>
                  <input
                    type="password"
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    className="input-field"
                    disabled={isSubmitting}
                    autoComplete="current-password"
                  />
                </div>
                <div>
                  <label className="block mb-2 font-bold text-sm text-gray-300">New Password</label>
                  <input
                    type="password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    className="input-field"
                    disabled={isSubmitting}
                    autoComplete="new-password"
                  />
                </div>
                <div>
                  <label className="block mb-2 font-bold text-sm text-gray-300">Confirm New Password</label>
                  <input
                    type="password"
                    value={confirmNewPassword}
                    onChange={(e) => setConfirmNewPassword(e.target.value)}
                    className="input-field"
                    disabled={isSubmitting}
                    autoComplete="new-password"
                  />
                </div>
              </div>
              <button
                onClick={onChangePassword}
                disabled={isSubmitting}
                className={isSubmitting ? 'btn-primary btn-disabled' : 'btn-primary'}
              >
                Update Password
              </button>
            </div>

            <div className="card border-2 border-error/20 mt-8">
              <h2 className="mt-0 mb-4 text-gray-200">Session Controls</h2>
              <p className="text-sm text-gray-400 mb-5">
                Revoke your active session or force sign-out on all devices.
              </p>
              <div className="flex flex-wrap gap-3">
                <button onClick={onLogoutCurrentSession} disabled={isSubmitting} className={isSubmitting ? 'btn-secondary btn-disabled' : 'btn-secondary'}>
                  Logout This Session
                </button>
                <button onClick={onLogoutAllSessions} disabled={isSubmitting} className={isSubmitting ? 'btn-danger btn-disabled' : 'btn-danger'}>
                  Logout All Sessions
                </button>
              </div>
            </div>

            {userIsAdmin && (
              <div className="card border-2 border-primary-500/30 mt-8">
                <h2 className="mt-0 mb-4 text-gray-200">Insider Risk Analytics</h2>
                <p className="text-sm text-gray-400 mb-5">
                  Review high-risk users, confidence factors, and tune behavior thresholds in real time.
                </p>

                <div className="flex flex-wrap gap-3 mb-5 items-end">
                  <div>
                    <label className="block mb-2 font-bold text-sm text-gray-300">High-Risk Threshold</label>
                    <input
                      type="number"
                      min={0}
                      max={100}
                      value={riskThresholdFilter}
                      onChange={(e) => setRiskThresholdFilter(e.target.value)}
                      className="input-field"
                      disabled={isSubmitting || riskPanelLoading}
                    />
                  </div>
                  <button
                    onClick={loadInsiderRiskData}
                    disabled={isSubmitting || riskPanelLoading}
                    className={isSubmitting || riskPanelLoading ? 'btn-secondary btn-disabled' : 'btn-secondary'}
                  >
                    Refresh Risk Data
                  </button>
                </div>

                {riskPanelLoading ? (
                  <div className="text-gray-400 text-sm">Loading insider-risk analytics...</div>
                ) : (
                  <div className="space-y-3 mb-6 max-h-80 overflow-y-auto pr-2">
                    {highRiskUsers.length === 0 && (
                      <div className="text-sm text-gray-400">No users currently above the selected threshold.</div>
                    )}
                    {highRiskUsers.map((riskUser) => (
                      <div key={riskUser.user_id} className="border border-dark-100 rounded-lg p-3 bg-dark-100/30">
                        <div className="flex flex-wrap justify-between gap-2 mb-2">
                          <div className="text-sm text-gray-200 font-semibold">User: {riskUser.user_id}</div>
                          <div className="text-xs text-gray-300">
                            Score: <strong>{riskUser.score.toFixed(1)}</strong> | Confidence: <strong>{riskUser.confidence_score.toFixed(1)}</strong> | Level: <strong>{riskUser.level}</strong>
                          </div>
                        </div>
                        <div className="text-xs text-gray-400 mb-2">{riskUser.explanation}</div>
                        {riskUser.factors.length > 0 && (
                          <ul className="text-xs text-gray-300 list-disc pl-5 space-y-1 mb-0">
                            {riskUser.factors.slice(0, 4).map((factor) => (
                              <li key={`${riskUser.user_id}-${factor}`}>{factor}</li>
                            ))}
                          </ul>
                        )}
                      </div>
                    ))}
                  </div>
                )}

                <h3 className="mt-0 mb-3 text-gray-200">Risk Policy Tuning</h3>
                <div className="grid gap-4 md:grid-cols-2 mb-5">
                  {POLICY_EDITABLE_KEYS.map((key) => (
                    <div key={key}>
                      <label className="block mb-2 font-bold text-sm text-gray-300">{key}</label>
                      <input
                        type="number"
                        step="0.1"
                        value={policyDraft[key] ?? ''}
                        onChange={(e) => setPolicyDraft((prev) => ({ ...prev, [key]: e.target.value }))}
                        className="input-field"
                        disabled={isSubmitting}
                      />
                      {riskPolicy[key] !== undefined && (
                        <div className="text-xs text-gray-500 mt-1">Current: {riskPolicy[key]}</div>
                      )}
                    </div>
                  ))}
                </div>
                <button
                  onClick={onSaveRiskPolicy}
                  disabled={isSubmitting}
                  className={isSubmitting ? 'btn-primary btn-disabled' : 'btn-primary'}
                >
                  Save Risk Policy
                </button>
              </div>
            )}

            {userIsAdmin && (
              <div className="card border-2 border-report/30 mt-8">
                <h2 className="mt-0 mb-4 text-gray-200">System Policy Governance</h2>
                <p className="text-sm text-gray-400 mb-5">
                  Manage retention and alert policy updates through audited change requests and peer approval.
                </p>

                <div className="flex flex-wrap gap-3 mb-5 items-end">
                  <div>
                    <label className="block mb-2 font-bold text-sm text-gray-300">Managed Policy</label>
                    <select
                      value={managedPolicyName}
                      onChange={(e) => setManagedPolicyName(e.target.value as ManagedPolicyName)}
                      className="input-field"
                      disabled={isSubmitting || managedPolicyLoading}
                    >
                      <option value="RETENTION_POLICY">RETENTION_POLICY</option>
                      <option value="ALERTING_POLICY">ALERTING_POLICY</option>
                    </select>
                  </div>
                  <button
                    onClick={loadManagedPolicyData}
                    disabled={isSubmitting || managedPolicyLoading}
                    className={isSubmitting || managedPolicyLoading ? 'btn-secondary btn-disabled' : 'btn-secondary'}
                  >
                    {managedPolicyLoading ? 'Loading...' : 'Refresh Policy Data'}
                  </button>
                </div>

                {managedPolicySnapshot && (
                  <div className="p-3 rounded-lg border border-dark-100 bg-dark-100/20 mb-4 text-sm text-gray-300">
                    <div>
                      Active Version: <strong>{managedPolicySnapshot.active_version}</strong> ({managedPolicySnapshot.source})
                    </div>
                    <div>
                      Last Approved: <strong>{managedPolicySnapshot.approved_at ? new Date(managedPolicySnapshot.approved_at).toLocaleString() : 'N/A'}</strong>
                    </div>
                  </div>
                )}

                <h3 className="mt-0 mb-3 text-gray-200">Submit Change Request</h3>
                <div className="grid gap-4 md:grid-cols-2 mb-4">
                  {MANAGED_POLICY_KEYS[managedPolicyName].map((key) => (
                    <div key={key}>
                      <label className="block mb-2 font-bold text-sm text-gray-300">{key}</label>
                      <input
                        type="number"
                        step="0.1"
                        value={managedPolicyDraft[key] ?? ''}
                        onChange={(e) => setManagedPolicyDraft((prev) => ({ ...prev, [key]: e.target.value }))}
                        className="input-field"
                        disabled={isSubmitting}
                      />
                    </div>
                  ))}
                </div>

                <div className="mb-4">
                  <label className="block mb-2 font-bold text-sm text-gray-300">Change Reason</label>
                  <textarea
                    value={managedPolicyReason}
                    onChange={(e) => setManagedPolicyReason(e.target.value)}
                    rows={3}
                    className="input-field"
                    placeholder="Why this policy change is required"
                    disabled={isSubmitting}
                  />
                </div>

                <button
                  onClick={onSubmitManagedPolicyRequest}
                  disabled={isSubmitting}
                  className={isSubmitting ? 'btn-primary btn-disabled' : 'btn-primary'}
                >
                  Submit Policy Change Request
                </button>

                <h3 className="mt-8 mb-3 text-gray-200">Review Requests</h3>
                <div className="mb-3">
                  <label className="block mb-2 font-bold text-sm text-gray-300">Review Note (optional)</label>
                  <input
                    value={managedPolicyReviewNote}
                    onChange={(e) => setManagedPolicyReviewNote(e.target.value)}
                    className="input-field"
                    placeholder="Approval or rejection context"
                    disabled={isSubmitting}
                  />
                </div>

                <div className="space-y-3 mb-6 max-h-72 overflow-y-auto pr-2">
                  {managedPolicyRequests.length === 0 && (
                    <div className="text-sm text-gray-400">No policy requests for this policy.</div>
                  )}
                  {managedPolicyRequests.map((requestItem) => (
                    <div key={requestItem.id} className="border border-dark-100 rounded-lg p-3 bg-dark-100/30">
                      <div className="flex flex-wrap justify-between gap-2 mb-2">
                        <div className="text-sm text-gray-200 font-semibold">{requestItem.status} • {requestItem.policy_name}</div>
                        <div className="text-xs text-gray-500">{new Date(requestItem.requested_at).toLocaleString()}</div>
                      </div>
                      <div className="text-xs text-gray-400 mb-2">{requestItem.reason}</div>
                      <div className="text-xs text-gray-500 mb-3">
                        Requested By: {requestItem.requested_by}
                        {requestItem.reviewed_by ? ` | Reviewed By: ${requestItem.reviewed_by}` : ''}
                      </div>
                      {requestItem.status === 'PENDING' && (
                        <div className="flex flex-wrap gap-2">
                          <button
                            onClick={() => onApproveManagedPolicyRequest(requestItem.id)}
                            disabled={isSubmitting}
                            className={isSubmitting ? 'btn-success btn-disabled' : 'btn-success'}
                          >
                            Approve
                          </button>
                          <button
                            onClick={() => onRejectManagedPolicyRequest(requestItem.id)}
                            disabled={isSubmitting}
                            className={isSubmitting ? 'btn-danger btn-disabled' : 'btn-danger'}
                          >
                            Reject
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>

                <h3 className="mt-0 mb-3 text-gray-200">Approved Versions</h3>
                <div className="space-y-2 max-h-56 overflow-y-auto pr-2">
                  {managedPolicyVersions.length === 0 && (
                    <div className="text-sm text-gray-400">No approved versions yet.</div>
                  )}
                  {managedPolicyVersions.map((version) => (
                    <div key={version.id} className="border border-dark-100 rounded-lg p-3 bg-dark-100/20 text-sm text-gray-300">
                      <div className="flex flex-wrap justify-between gap-2">
                        <strong>v{version.version_number}</strong>
                        <span className="text-xs text-gray-500">{new Date(version.approved_at).toLocaleString()}</span>
                      </div>
                      <div className="text-xs text-gray-500">Approved By: {version.approved_by}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {userIsAdmin && (
              <div className="card border-2 border-warning/30 mt-8">
                <h2 className="mt-0 mb-4 text-gray-200">Hash Migration Orchestration</h2>
                <p className="text-sm text-gray-400 mb-5">
                  Operate the dual-hash pipeline for algorithm migration with explicit start, backfill, finalize, and rollback controls.
                </p>

                <div className="flex flex-wrap gap-3 mb-5 items-end">
                  <button
                    onClick={loadHashMigrationData}
                    disabled={isSubmitting || hashMigrationLoading}
                    className={isSubmitting || hashMigrationLoading ? 'btn-secondary btn-disabled' : 'btn-secondary'}
                  >
                    {hashMigrationLoading ? 'Loading...' : 'Refresh Hash Status'}
                  </button>
                </div>

                {hashMigrationStatus && (
                  <div className="p-3 rounded-lg border border-dark-100 bg-dark-100/20 mb-4 text-sm text-gray-300">
                    <div>Dual Hash Enabled: <strong>{hashMigrationStatus.enabled ? 'Yes' : 'No'}</strong></div>
                    <div>Current Algorithm: <strong>{hashMigrationStatus.current_algorithm}</strong></div>
                    <div>Migration Algorithm: <strong>{hashMigrationStatus.migration_algorithm}</strong></div>
                    <div>
                      Coverage: <strong>{hashMigrationStatus.coverage_percent.toFixed(2)}%</strong>
                      {' '}({hashMigrationStatus.migrated_evidence}/{hashMigrationStatus.total_evidence})
                    </div>
                    <div>Pending Evidence: <strong>{hashMigrationStatus.pending_evidence}</strong></div>
                  </div>
                )}

                <div className="grid gap-4 md:grid-cols-2 mb-4">
                  <div>
                    <label className="block mb-2 font-bold text-sm text-gray-300">Migration Algorithm</label>
                    <select
                      value={hashMigrationAlgorithm}
                      onChange={(e) => setHashMigrationAlgorithm(e.target.value)}
                      className="input-field"
                      disabled={isSubmitting || hashMigrationLoading || Boolean(hashMigrationStatus?.enabled)}
                    >
                      {selectableHashAlgorithms.map((algorithm) => (
                        <option key={algorithm} value={algorithm}>
                          {algorithm}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block mb-2 font-bold text-sm text-gray-300">Backfill Batch Size</label>
                    <input
                      type="number"
                      min={1}
                      max={2000}
                      value={hashBackfillLimit}
                      onChange={(e) => setHashBackfillLimit(e.target.value)}
                      className="input-field"
                      disabled={isSubmitting || hashMigrationLoading}
                    />
                  </div>
                </div>

                <div className="flex flex-wrap gap-3">
                  <button
                    onClick={onStartHashMigration}
                    disabled={isSubmitting || hashMigrationLoading || Boolean(hashMigrationStatus?.enabled)}
                    className={isSubmitting || hashMigrationLoading || Boolean(hashMigrationStatus?.enabled) ? 'btn-primary btn-disabled' : 'btn-primary'}
                  >
                    Start Dual-Hash Migration
                  </button>
                  <button
                    onClick={onRunHashBackfill}
                    disabled={isSubmitting || hashMigrationLoading || !hashMigrationStatus?.enabled}
                    className={isSubmitting || hashMigrationLoading || !hashMigrationStatus?.enabled ? 'btn-secondary btn-disabled' : 'btn-secondary'}
                  >
                    Run Backfill Batch
                  </button>
                  <button
                    onClick={onFinalizeHashMigration}
                    disabled={isSubmitting || hashMigrationLoading || !hashMigrationStatus?.enabled}
                    className={isSubmitting || hashMigrationLoading || !hashMigrationStatus?.enabled ? 'btn-success btn-disabled' : 'btn-success'}
                  >
                    Finalize Migration
                  </button>
                  <button
                    onClick={onRollbackHashMigration}
                    disabled={isSubmitting || hashMigrationLoading || !hashMigrationStatus?.enabled}
                    className={isSubmitting || hashMigrationLoading || !hashMigrationStatus?.enabled ? 'btn-danger btn-disabled' : 'btn-danger'}
                  >
                    Rollback Migration
                  </button>
                </div>
              </div>
            )}

            {userIsAdmin && (
              <div className="card border-2 border-warning/30 mt-8">
                <h2 className="mt-0 mb-4 text-gray-200">Admin MFA Recovery</h2>
                <p className="text-sm text-gray-400 mb-5">
                  Reset MFA for a user who lost their authenticator access. This action is fully audited.
                </p>

                <div className="grid gap-4 mb-5">
                  <div>
                    <label className="block mb-2 font-bold text-sm text-gray-300">Target User</label>
                    <select
                      value={selectedUserId}
                      onChange={(e) => setSelectedUserId(e.target.value)}
                      className="input-field"
                      disabled={isSubmitting}
                    >
                      <option value="">-- Select User --</option>
                      {adminUsers.map((user) => (
                        <option key={user.id} value={user.id}>
                          {user.username} ({user.role})
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="block mb-2 font-bold text-sm text-gray-300">Recovery Reason</label>
                    <textarea
                      value={recoveryReason}
                      onChange={(e) => setRecoveryReason(e.target.value)}
                      rows={3}
                      className="input-field"
                      placeholder="Reason for admin-assisted MFA recovery"
                      disabled={isSubmitting}
                    />
                  </div>

                  <label className="flex items-center gap-2 text-sm text-gray-300">
                    <input
                      type="checkbox"
                      checked={revokeTargetSessions}
                      onChange={(e) => setRevokeTargetSessions(e.target.checked)}
                      disabled={isSubmitting}
                    />
                    Revoke all target user sessions immediately
                  </label>
                </div>

                <button
                  onClick={onAdminRecover}
                  disabled={isSubmitting}
                  className={isSubmitting ? 'btn-warning btn-disabled' : 'btn-warning'}
                >
                  Execute Admin MFA Recovery
                </button>
              </div>
            )}
          </>
        )}
      </div>
    </Layout>
  );
};

export default Security;
