/**
 * Case Management Page - EVIDEX
 *
 * Manage investigation cases:
 * - Create cases (admin)
 * - Assign investigators (admin)
 * - Link evidence to cases (admin/investigator)
 * - Track timeline, notes, comments, and tasks
 */

import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/useAuth';
import { getUserRole, isAdmin, getUserId } from '../utils/getUserRole';
import {
  listCases,
  createCase,
  closeCase,
  archiveCase,
  getCase,
  getCaseTimeline,
  listCaseNotes,
  createCaseNote,
  assignInvestigator,
  linkEvidenceToCase,
  listCaseComments,
  createCaseComment,
  listCaseTasks,
  createCaseTask,
  updateCaseTask,
  type CaseTimelineEvent,
  type CaseNote,
  type CaseDetailResponse,
  type CaseComment,
  type CaseTask,
} from '../api/cases.api';
import type { CaseCreateRequest } from '../api/cases.api';
import { getAllUsers, type AdminUserRecord } from '../api/auth.api';
import { listEvidence, type Evidence } from '../api/evidence.api';
import type { Case as CaseType } from '../types';
import Layout from '../components/Layout';

type ApiError = {
  response?: {
    status?: number;
    data?: {
      detail?: unknown;
    };
  };
};

type TaskStatus = 'OPEN' | 'IN_PROGRESS' | 'BLOCKED' | 'DONE';

const getStatusCode = (err: unknown): number | undefined => {
  const apiError = err as ApiError;
  return apiError.response?.status;
};

const getErrorDetail = (err: unknown): string | undefined => {
  const apiError = err as ApiError;
  const detail = apiError.response?.data?.detail;
  return typeof detail === 'string' ? detail : undefined;
};

const formatDate = (dateString: string): string => {
  const date = new Date(dateString);
  if (Number.isNaN(date.getTime())) {
    return 'N/A';
  }
  return date.toLocaleString();
};

const shortId = (value?: string): string => {
  if (!value) {
    return 'N/A';
  }
  return value.length > 12 ? `${value.substring(0, 12)}...` : value;
};

const Cases: React.FC = () => {
  const navigate = useNavigate();
  const { logout } = useAuth();

  const [cases, setCases] = useState<CaseType[]>([]);
  const [evidenceList, setEvidenceList] = useState<Evidence[]>([]);
  const [users, setUsers] = useState<AdminUserRecord[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [isCreating, setIsCreating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');

  const userIsAdmin = isAdmin();
  const userRole = getUserRole();
  const userId = getUserId();
  const canWriteCase = userRole === 'admin' || userRole === 'investigator';

  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [caseDetailsByCase, setCaseDetailsByCase] = useState<Record<string, CaseDetailResponse>>({});
  const [timelineByCase, setTimelineByCase] = useState<Record<string, CaseTimelineEvent[]>>({});
  const [notesByCase, setNotesByCase] = useState<Record<string, CaseNote[]>>({});
  const [commentsByCase, setCommentsByCase] = useState<Record<string, CaseComment[]>>({});
  const [tasksByCase, setTasksByCase] = useState<Record<string, CaseTask[]>>({});

  const [caseLoadingId, setCaseLoadingId] = useState<string | null>(null);
  const [caseActionId, setCaseActionId] = useState<string | null>(null);

  const [noteDraftByCase, setNoteDraftByCase] = useState<Record<string, string>>({});
  const [noteTypeByCase, setNoteTypeByCase] = useState<Record<string, 'GENERAL' | 'FINDING' | 'ACTION' | 'LEGAL'>>({});
  const [assignmentByCase, setAssignmentByCase] = useState<Record<string, string>>({});
  const [evidenceLinkByCase, setEvidenceLinkByCase] = useState<Record<string, string>>({});
  const [commentDraftByCase, setCommentDraftByCase] = useState<Record<string, string>>({});
  const [taskTitleByCase, setTaskTitleByCase] = useState<Record<string, string>>({});
  const [taskDescriptionByCase, setTaskDescriptionByCase] = useState<Record<string, string>>({});
  const [taskAssigneeByCase, setTaskAssigneeByCase] = useState<Record<string, string>>({});
  const [taskDueByCase, setTaskDueByCase] = useState<Record<string, string>>({});

  const investigators = useMemo(
    () => users.filter((user) => user.role.toLowerCase() === 'investigator'),
    [users]
  );

  const getUserLabel = useCallback(
    (id?: string) => {
      if (!id) {
        return 'Unassigned';
      }
      const match = users.find((user) => user.id === id);
      if (!match) {
        return shortId(id);
      }
      return `${match.username} (${match.role})`;
    },
    [users]
  );

  const loadCases = useCallback(async () => {
    setIsLoading(true);
    setError(null);

    try {
      const data = await listCases();
      setCases(data);
    } catch (err: unknown) {
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/login');
      } else {
        setError('Failed to load cases');
      }
    } finally {
      setIsLoading(false);
    }
  }, [logout, navigate]);

  const loadReferenceData = useCallback(async () => {
    try {
      const requests: Array<Promise<unknown>> = [listEvidence()];
      if (userIsAdmin) {
        requests.push(getAllUsers());
      }
      const [evidenceData, usersData] = await Promise.all(requests);
      setEvidenceList(evidenceData as Evidence[]);
      if (Array.isArray(usersData)) {
        setUsers(usersData as AdminUserRecord[]);
      }
    } catch (err: unknown) {
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/login');
      }
    }
  }, [logout, navigate, userIsAdmin]);

  useEffect(() => {
    void loadCases();
    void loadReferenceData();
  }, [loadCases, loadReferenceData]);

  const loadCaseDetails = useCallback(async (caseId: string) => {
    setCaseLoadingId(caseId);
    setError(null);
    try {
      const [details, timeline, notes, comments, tasks] = await Promise.all([
        getCase(caseId),
        getCaseTimeline(caseId),
        listCaseNotes(caseId),
        listCaseComments(caseId),
        listCaseTasks(caseId),
      ]);

      setCaseDetailsByCase((prev) => ({ ...prev, [caseId]: details }));
      setTimelineByCase((prev) => ({ ...prev, [caseId]: timeline.events }));
      setNotesByCase((prev) => ({ ...prev, [caseId]: notes }));
      setCommentsByCase((prev) => ({ ...prev, [caseId]: comments }));
      setTasksByCase((prev) => ({ ...prev, [caseId]: tasks }));
    } catch (err: unknown) {
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/login');
      } else {
        setError(getErrorDetail(err) || 'Failed to load case details');
      }
    } finally {
      setCaseLoadingId(null);
    }
  }, [logout, navigate]);

  const refreshCaseAndDetails = async (caseId: string) => {
    await Promise.all([loadCases(), loadCaseDetails(caseId)]);
  };

  const toggleCaseDetails = async (caseId: string) => {
    if (selectedCaseId === caseId) {
      setSelectedCaseId(null);
      return;
    }

    setSelectedCaseId(caseId);
    if (!caseDetailsByCase[caseId]) {
      await loadCaseDetails(caseId);
    }
  };

  const handleCreateCase = async (e: React.FormEvent) => {
    e.preventDefault();

    if (!title.trim()) {
      setError('Case title is required');
      return;
    }

    setIsCreating(true);
    setError(null);
    setSuccess(null);

    try {
      const caseData: CaseCreateRequest = {
        title: title.trim(),
        description: description.trim(),
      };

      await createCase(caseData);
      setSuccess('Case created successfully');
      setTitle('');
      setDescription('');
      setShowCreateForm(false);
      await loadCases();
    } catch (err: unknown) {
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/login');
      } else if (getStatusCode(err) === 403) {
        setError('Only administrators can create cases');
      } else {
        setError(getErrorDetail(err) || 'Failed to create case');
      }
    } finally {
      setIsCreating(false);
    }
  };

  const handleCloseCase = async (caseId: string) => {
    setCaseActionId(caseId);
    setError(null);
    setSuccess(null);
    try {
      const result = await closeCase(caseId);
      setSuccess(result.message);
      await refreshCaseAndDetails(caseId);
    } catch (err: unknown) {
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/login');
      } else {
        setError(getErrorDetail(err) || 'Failed to close case');
      }
    } finally {
      setCaseActionId(null);
    }
  };

  const handleArchiveCase = async (caseId: string) => {
    setCaseActionId(caseId);
    setError(null);
    setSuccess(null);
    try {
      const result = await archiveCase(caseId);
      setSuccess(result.message);
      await refreshCaseAndDetails(caseId);
    } catch (err: unknown) {
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/login');
      } else {
        setError(getErrorDetail(err) || 'Failed to archive case');
      }
    } finally {
      setCaseActionId(null);
    }
  };

  const handleAssignInvestigator = async (caseId: string) => {
    const investigatorId = assignmentByCase[caseId];
    if (!investigatorId) {
      setError('Select an investigator first');
      return;
    }

    setCaseActionId(caseId);
    setError(null);
    setSuccess(null);
    try {
      await assignInvestigator(caseId, investigatorId);
      setSuccess('Investigator assigned to case');
      setAssignmentByCase((prev) => ({ ...prev, [caseId]: '' }));
      await refreshCaseAndDetails(caseId);
    } catch (err: unknown) {
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/login');
      } else {
        setError(getErrorDetail(err) || 'Failed to assign investigator');
      }
    } finally {
      setCaseActionId(null);
    }
  };

  const handleLinkEvidence = async (caseId: string) => {
    const evidenceId = evidenceLinkByCase[caseId];
    if (!evidenceId) {
      setError('Select evidence first');
      return;
    }

    setCaseActionId(caseId);
    setError(null);
    setSuccess(null);
    try {
      await linkEvidenceToCase(caseId, evidenceId);
      setSuccess('Evidence linked to case');
      setEvidenceLinkByCase((prev) => ({ ...prev, [caseId]: '' }));
      await refreshCaseAndDetails(caseId);
    } catch (err: unknown) {
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/login');
      } else {
        setError(getErrorDetail(err) || 'Failed to link evidence');
      }
    } finally {
      setCaseActionId(null);
    }
  };

  const handleAddNote = async (caseId: string) => {
    const noteText = (noteDraftByCase[caseId] || '').trim();
    if (!noteText) {
      setError('Note text is required');
      return;
    }

    setCaseActionId(caseId);
    setError(null);
    setSuccess(null);
    try {
      await createCaseNote(caseId, noteText, noteTypeByCase[caseId] || 'GENERAL');
      setSuccess('Signed note added');
      setNoteDraftByCase((prev) => ({ ...prev, [caseId]: '' }));
      await loadCaseDetails(caseId);
    } catch (err: unknown) {
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/login');
      } else {
        setError(getErrorDetail(err) || 'Failed to add case note');
      }
    } finally {
      setCaseActionId(null);
    }
  };

  const handleAddComment = async (caseId: string) => {
    const commentText = (commentDraftByCase[caseId] || '').trim();
    if (!commentText) {
      setError('Comment text is required');
      return;
    }

    setCaseActionId(caseId);
    setError(null);
    setSuccess(null);
    try {
      await createCaseComment(caseId, commentText);
      setSuccess('Comment added');
      setCommentDraftByCase((prev) => ({ ...prev, [caseId]: '' }));
      await loadCaseDetails(caseId);
    } catch (err: unknown) {
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/login');
      } else {
        setError(getErrorDetail(err) || 'Failed to add comment');
      }
    } finally {
      setCaseActionId(null);
    }
  };

  const handleCreateTask = async (caseId: string) => {
    const taskTitle = (taskTitleByCase[caseId] || '').trim();
    if (!taskTitle) {
      setError('Task title is required');
      return;
    }

    const dueLocal = taskDueByCase[caseId];
    const dueAtIso = dueLocal ? new Date(dueLocal).toISOString() : undefined;
    const assignedTo = taskAssigneeByCase[caseId] || undefined;

    setCaseActionId(caseId);
    setError(null);
    setSuccess(null);
    try {
      await createCaseTask(caseId, {
        title: taskTitle,
        description: (taskDescriptionByCase[caseId] || '').trim() || undefined,
        assigned_to: assignedTo,
        due_at: dueAtIso,
      });

      setSuccess('Case task created');
      setTaskTitleByCase((prev) => ({ ...prev, [caseId]: '' }));
      setTaskDescriptionByCase((prev) => ({ ...prev, [caseId]: '' }));
      setTaskAssigneeByCase((prev) => ({ ...prev, [caseId]: '' }));
      setTaskDueByCase((prev) => ({ ...prev, [caseId]: '' }));
      await loadCaseDetails(caseId);
    } catch (err: unknown) {
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/login');
      } else {
        setError(getErrorDetail(err) || 'Failed to create task');
      }
    } finally {
      setCaseActionId(null);
    }
  };

  const handleUpdateTaskStatus = async (
    caseId: string,
    taskId: string,
    status: TaskStatus
  ) => {
    setCaseActionId(caseId);
    setError(null);
    setSuccess(null);
    try {
      await updateCaseTask(caseId, taskId, { status });
      setSuccess('Task status updated');
      await loadCaseDetails(caseId);
    } catch (err: unknown) {
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/login');
      } else {
        setError(getErrorDetail(err) || 'Failed to update task status');
      }
    } finally {
      setCaseActionId(null);
    }
  };

  const canUpdateTask = (task: CaseTask): boolean => {
    if (userRole === 'admin') {
      return true;
    }
    if (!userId) {
      return false;
    }
    return task.created_by === userId || task.assigned_to === userId;
  };

  const getStatusBadgeClass = (status: string): string => {
    switch (status) {
      case 'OPEN':
        return 'badge-success';
      case 'CLOSED':
        return 'badge bg-dark-200 text-gray-400';
      case 'ARCHIVED':
        return 'badge-warning';
      default:
        return 'badge bg-dark-200 text-gray-400';
    }
  };

  const getTaskStatusBadgeClass = (status: TaskStatus): string => {
    switch (status) {
      case 'OPEN':
        return 'badge bg-dark-200 text-gray-300';
      case 'IN_PROGRESS':
        return 'badge-info';
      case 'BLOCKED':
        return 'badge-warning';
      case 'DONE':
        return 'badge-success';
      default:
        return 'badge bg-dark-200 text-gray-300';
    }
  };

  return (
    <Layout>
      <div className="max-w-6xl mx-auto p-8">
        <div className="section-header">
          <div className="flex justify-between items-center gap-4">
            <div>
              <h1 className="section-title m-0">Case Management</h1>
              <p className="mt-3 mb-0 text-gray-400">
                Organize investigations, assign collaborators, and track evidence movement
              </p>
            </div>

            {userIsAdmin && (
              <button
                onClick={() => setShowCreateForm(!showCreateForm)}
                className={showCreateForm ? 'btn-secondary' : 'btn-success'}
              >
                {showCreateForm ? 'Cancel' : '+ Create Case'}
              </button>
            )}
          </div>
        </div>

        {success && <div className="alert-success mb-6">{success}</div>}
        {error && <div className="alert-error mb-6">{error}</div>}

        {showCreateForm && userIsAdmin && (
          <div className="card mb-8 border-2 border-success/30">
            <h2 className="mt-0 text-gray-200 mb-6">Create New Case</h2>

            <form onSubmit={handleCreateCase}>
              <div className="mb-6">
                <label htmlFor="title" className="block mb-2 font-bold text-gray-300">
                  Case Title *
                </label>
                <input
                  id="title"
                  type="text"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  disabled={isCreating}
                  placeholder="Enter case title"
                  className="input-field"
                />
              </div>

              <div className="mb-6">
                <label htmlFor="description" className="block mb-2 font-bold text-gray-300">
                  Description
                </label>
                <textarea
                  id="description"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  disabled={isCreating}
                  placeholder="Enter case description (optional)"
                  rows={4}
                  className="input-field resize-y"
                />
              </div>

              <button
                type="submit"
                disabled={isCreating || !title.trim()}
                className={isCreating || !title.trim() ? 'btn-primary btn-disabled' : 'btn-primary'}
              >
                {isCreating ? 'Creating...' : 'Create Case'}
              </button>
            </form>
          </div>
        )}

        <div>
          <div className="flex justify-between items-center mb-6">
            <h2 className="m-0 text-gray-200">Cases</h2>
            <button
              onClick={loadCases}
              disabled={isLoading}
              className={isLoading ? 'btn-secondary btn-disabled' : 'btn-secondary'}
            >
              {isLoading ? 'Loading...' : '↻ Refresh'}
            </button>
          </div>

          {isLoading ? (
            <div className="text-center py-12 text-gray-400">Loading cases...</div>
          ) : cases.length === 0 ? (
            <div className="text-center py-16 card text-gray-400">
              No cases found. {userIsAdmin && 'Create your first case above.'}
            </div>
          ) : (
            <div className="grid gap-6">
              {cases.map((caseItem) => {
                const caseDetails = caseDetailsByCase[caseItem.id];
                const assignedIds = caseDetails?.assigned_investigators || [];
                const linkedEvidenceIds = caseDetails?.linked_evidence_ids || [];

                const availableInvestigators = investigators.filter(
                  (investigator) => !assignedIds.includes(investigator.id)
                );

                const availableEvidence = evidenceList.filter(
                  (evidence) => !linkedEvidenceIds.includes(evidence.id)
                );

                const taskAssignableUsers = Array.from(
                  new Set([...assignedIds, ...investigators.map((investigator) => investigator.id)])
                ).map((id) => ({ id, label: getUserLabel(id) }));

                return (
                  <div key={caseItem.id} className="card-hover">
                    <div className="flex justify-between items-start mb-4 gap-4">
                      <div className="flex-1 min-w-0">
                        <h3 className="mt-0 mb-2 text-primary-400 text-xl font-bold">{caseItem.title}</h3>
                        <p className="m-0 text-gray-400 text-sm">
                          {caseItem.description || 'No description provided'}
                        </p>
                      </div>
                      <span className={`${getStatusBadgeClass(caseItem.status)} ml-2`}>{caseItem.status}</span>
                    </div>

                    <div className="text-sm text-gray-500 space-y-1">
                      <div>
                        Case ID:{' '}
                        <code className="text-xs text-primary-400 bg-dark-200 px-2 py-1 rounded">
                          {caseItem.id}
                        </code>
                      </div>
                      <div>
                        Created: <span className="text-gray-400">{formatDate(caseItem.created_at)}</span>
                      </div>
                    </div>

                    <div className="mt-4 flex flex-wrap gap-2">
                      <button
                        onClick={() => toggleCaseDetails(caseItem.id)}
                        className="btn-secondary"
                        disabled={caseLoadingId === caseItem.id}
                      >
                        {selectedCaseId === caseItem.id ? 'Hide Details' : 'View Details'}
                      </button>

                      {canWriteCase && caseItem.status === 'OPEN' && (
                        <button
                          onClick={() => handleCloseCase(caseItem.id)}
                          className={caseActionId === caseItem.id ? 'btn-warning btn-disabled' : 'btn-warning'}
                          disabled={caseActionId === caseItem.id}
                        >
                          Close Case
                        </button>
                      )}

                      {userIsAdmin && caseItem.status === 'CLOSED' && (
                        <button
                          onClick={() => handleArchiveCase(caseItem.id)}
                          className={caseActionId === caseItem.id ? 'btn-danger btn-disabled' : 'btn-danger'}
                          disabled={caseActionId === caseItem.id}
                        >
                          Archive Case
                        </button>
                      )}
                    </div>

                    {selectedCaseId === caseItem.id && (
                      <div className="mt-5 p-4 rounded-lg border border-dark-100 bg-dark-200/40 space-y-6">
                        {caseLoadingId === caseItem.id ? (
                          <div className="text-sm text-gray-400">Loading case details...</div>
                        ) : (
                          <>
                            <div className="grid md:grid-cols-2 gap-4">
                              <div className="rounded-lg border border-dark-100 bg-dark-100/40 p-3">
                                <h4 className="m-0 mb-2 text-gray-200">Assigned Investigators</h4>
                                {assignedIds.length === 0 ? (
                                  <div className="text-sm text-gray-400">No investigators assigned.</div>
                                ) : (
                                  <ul className="m-0 p-0 list-none space-y-1">
                                    {assignedIds.map((id) => (
                                      <li key={id} className="text-sm text-gray-300">
                                        {getUserLabel(id)}
                                      </li>
                                    ))}
                                  </ul>
                                )}
                              </div>

                              <div className="rounded-lg border border-dark-100 bg-dark-100/40 p-3">
                                <h4 className="m-0 mb-2 text-gray-200">Linked Evidence</h4>
                                {linkedEvidenceIds.length === 0 ? (
                                  <div className="text-sm text-gray-400">No evidence linked yet.</div>
                                ) : (
                                  <ul className="m-0 p-0 list-none space-y-1">
                                    {linkedEvidenceIds.map((id) => {
                                      const match = evidenceList.find((item) => item.id === id);
                                      return (
                                        <li key={id} className="text-sm text-gray-300">
                                          {match ? `${match.filename} (${shortId(id)})` : shortId(id)}
                                        </li>
                                      );
                                    })}
                                  </ul>
                                )}
                              </div>
                            </div>

                            {userIsAdmin && caseItem.status !== 'ARCHIVED' && (
                              <div className="rounded-lg border border-dark-100 bg-dark-100/40 p-3">
                                <h4 className="m-0 mb-3 text-gray-200">Assign Investigator</h4>
                                {availableInvestigators.length === 0 ? (
                                  <div className="text-sm text-gray-400">All investigators are already assigned.</div>
                                ) : (
                                  <div className="grid md:grid-cols-[1fr_auto] gap-2">
                                    <select
                                      value={assignmentByCase[caseItem.id] || ''}
                                      onChange={(e) =>
                                        setAssignmentByCase((prev) => ({
                                          ...prev,
                                          [caseItem.id]: e.target.value,
                                        }))
                                      }
                                      className="input-field"
                                      disabled={caseActionId === caseItem.id}
                                    >
                                      <option value="">-- Select Investigator --</option>
                                      {availableInvestigators.map((investigator) => (
                                        <option key={investigator.id} value={investigator.id}>
                                          {investigator.username} ({investigator.email})
                                        </option>
                                      ))}
                                    </select>
                                    <button
                                      onClick={() => handleAssignInvestigator(caseItem.id)}
                                      className={caseActionId === caseItem.id ? 'btn-primary btn-disabled' : 'btn-primary'}
                                      disabled={caseActionId === caseItem.id || !assignmentByCase[caseItem.id]}
                                    >
                                      Assign
                                    </button>
                                  </div>
                                )}
                              </div>
                            )}

                            {canWriteCase && caseItem.status !== 'ARCHIVED' && (
                              <div className="rounded-lg border border-dark-100 bg-dark-100/40 p-3">
                                <h4 className="m-0 mb-3 text-gray-200">Link Evidence To Case</h4>
                                {availableEvidence.length === 0 ? (
                                  <div className="text-sm text-gray-400">All available evidence is already linked.</div>
                                ) : (
                                  <div className="grid md:grid-cols-[1fr_auto] gap-2">
                                    <select
                                      value={evidenceLinkByCase[caseItem.id] || ''}
                                      onChange={(e) =>
                                        setEvidenceLinkByCase((prev) => ({
                                          ...prev,
                                          [caseItem.id]: e.target.value,
                                        }))
                                      }
                                      className="input-field"
                                      disabled={caseActionId === caseItem.id}
                                    >
                                      <option value="">-- Select Evidence --</option>
                                      {availableEvidence.map((evidence) => (
                                        <option key={evidence.id} value={evidence.id}>
                                          {evidence.filename} ({shortId(evidence.id)})
                                        </option>
                                      ))}
                                    </select>
                                    <button
                                      onClick={() => handleLinkEvidence(caseItem.id)}
                                      className={caseActionId === caseItem.id ? 'btn-primary btn-disabled' : 'btn-primary'}
                                      disabled={caseActionId === caseItem.id || !evidenceLinkByCase[caseItem.id]}
                                    >
                                      Link
                                    </button>
                                  </div>
                                )}
                              </div>
                            )}

                            <div>
                              <h4 className="m-0 mb-3 text-gray-200">Investigation Timeline</h4>
                              <div className="space-y-2 max-h-56 overflow-y-auto pr-2">
                                {(timelineByCase[caseItem.id] || []).map((event, index) => (
                                  <div
                                    key={`${event.reference_id || event.timestamp}-${index}`}
                                    className="text-xs text-gray-300 border-l-2 border-primary-500/40 pl-3 py-1"
                                  >
                                    <div className="text-primary-300 font-semibold">{event.event_type}</div>
                                    <div className="text-gray-400">{formatDate(event.timestamp)}</div>
                                    {event.details && <div className="text-gray-300">{event.details}</div>}
                                  </div>
                                ))}
                                {(timelineByCase[caseItem.id] || []).length === 0 && (
                                  <div className="text-sm text-gray-400">No timeline events found.</div>
                                )}
                              </div>
                            </div>

                            <div>
                              <h4 className="m-0 mb-3 text-gray-200">Investigation Notes</h4>
                              <div className="space-y-2 max-h-52 overflow-y-auto pr-2">
                                {(notesByCase[caseItem.id] || []).map((note) => (
                                  <div
                                    key={note.id}
                                    className="text-xs border border-dark-100 rounded p-2 bg-dark-100/40"
                                  >
                                    <div className="flex justify-between items-center mb-1 gap-2">
                                      <span className="text-primary-300 font-semibold">{note.note_type}</span>
                                      <span className={note.signature_valid ? 'text-success' : 'text-error'}>
                                        {note.signature_valid ? 'Signed' : 'Signature Invalid'}
                                      </span>
                                    </div>
                                    <div className="text-gray-300 whitespace-pre-wrap">{note.note}</div>
                                    <div className="text-gray-500 mt-1">{formatDate(note.created_at)}</div>
                                  </div>
                                ))}
                                {(notesByCase[caseItem.id] || []).length === 0 && (
                                  <div className="text-sm text-gray-400">No signed notes yet.</div>
                                )}
                              </div>

                              {canWriteCase && caseItem.status !== 'ARCHIVED' && (
                                <div className="mt-4 grid gap-2">
                                  <select
                                    value={noteTypeByCase[caseItem.id] || 'GENERAL'}
                                    onChange={(e) =>
                                      setNoteTypeByCase((prev) => ({
                                        ...prev,
                                        [caseItem.id]: e.target.value as 'GENERAL' | 'FINDING' | 'ACTION' | 'LEGAL',
                                      }))
                                    }
                                    className="input-field"
                                    disabled={caseActionId === caseItem.id}
                                  >
                                    <option value="GENERAL">GENERAL</option>
                                    <option value="FINDING">FINDING</option>
                                    <option value="ACTION">ACTION</option>
                                    <option value="LEGAL">LEGAL</option>
                                  </select>
                                  <textarea
                                    value={noteDraftByCase[caseItem.id] || ''}
                                    onChange={(e) =>
                                      setNoteDraftByCase((prev) => ({
                                        ...prev,
                                        [caseItem.id]: e.target.value,
                                      }))
                                    }
                                    rows={3}
                                    placeholder="Add signed investigation note"
                                    className="input-field resize-y"
                                    disabled={caseActionId === caseItem.id}
                                  />
                                  <button
                                    onClick={() => handleAddNote(caseItem.id)}
                                    className={caseActionId === caseItem.id ? 'btn-primary btn-disabled' : 'btn-primary'}
                                    disabled={caseActionId === caseItem.id}
                                  >
                                    Add Signed Note
                                  </button>
                                </div>
                              )}
                            </div>

                            <div>
                              <h4 className="m-0 mb-3 text-gray-200">Case Comments</h4>
                              <div className="space-y-2 max-h-44 overflow-y-auto pr-2">
                                {(commentsByCase[caseItem.id] || []).map((comment) => (
                                  <div key={comment.id} className="text-xs border border-dark-100 rounded p-2 bg-dark-100/40">
                                    <div className="flex justify-between items-center mb-1 gap-2">
                                      <span className="text-primary-300 font-semibold">Author: {shortId(comment.author_id)}</span>
                                      <span className={comment.signature_valid ? 'text-success' : 'text-error'}>
                                        {comment.signature_valid ? 'Signed' : 'Signature Invalid'}
                                      </span>
                                    </div>
                                    <div className="text-gray-300 whitespace-pre-wrap">{comment.comment}</div>
                                    <div className="text-gray-500 mt-1">{formatDate(comment.created_at)}</div>
                                  </div>
                                ))}
                                {(commentsByCase[caseItem.id] || []).length === 0 && (
                                  <div className="text-sm text-gray-400">No comments yet.</div>
                                )}
                              </div>

                              <div className="mt-4 grid gap-2">
                                <textarea
                                  value={commentDraftByCase[caseItem.id] || ''}
                                  onChange={(e) =>
                                    setCommentDraftByCase((prev) => ({
                                      ...prev,
                                      [caseItem.id]: e.target.value,
                                    }))
                                  }
                                  rows={2}
                                  placeholder="Add signed case comment"
                                  className="input-field resize-y"
                                  disabled={caseActionId === caseItem.id}
                                />
                                <button
                                  onClick={() => handleAddComment(caseItem.id)}
                                  className={caseActionId === caseItem.id ? 'btn-secondary btn-disabled' : 'btn-secondary'}
                                  disabled={caseActionId === caseItem.id}
                                >
                                  Add Comment
                                </button>
                              </div>
                            </div>

                            <div>
                              <h4 className="m-0 mb-3 text-gray-200">Case Tasks</h4>
                              <div className="space-y-2 max-h-56 overflow-y-auto pr-2 mb-4">
                                {(tasksByCase[caseItem.id] || []).map((task) => (
                                  <div key={task.id} className="border border-dark-100 rounded p-3 bg-dark-100/40">
                                    <div className="flex justify-between items-start gap-3">
                                      <div>
                                        <div className="text-sm text-gray-200 font-semibold">{task.title}</div>
                                        {task.description && (
                                          <div className="text-xs text-gray-400 mt-1">{task.description}</div>
                                        )}
                                      </div>
                                      <span className={getTaskStatusBadgeClass(task.status)}>{task.status}</span>
                                    </div>

                                    <div className="text-xs text-gray-400 mt-2 space-y-1">
                                      <div>Created by: {getUserLabel(task.created_by)}</div>
                                      <div>Assigned to: {getUserLabel(task.assigned_to)}</div>
                                      <div>Due: {task.due_at ? formatDate(task.due_at) : 'Not set'}</div>
                                      <div>Created: {formatDate(task.created_at)}</div>
                                      <div>Completed: {task.completed_at ? formatDate(task.completed_at) : 'N/A'}</div>
                                    </div>

                                    {canUpdateTask(task) && (
                                      <div className="mt-2">
                                        <select
                                          value={task.status}
                                          onChange={(e) =>
                                            handleUpdateTaskStatus(
                                              caseItem.id,
                                              task.id,
                                              e.target.value as TaskStatus
                                            )
                                          }
                                          className="input-field"
                                          disabled={caseActionId === caseItem.id}
                                        >
                                          <option value="OPEN">OPEN</option>
                                          <option value="IN_PROGRESS">IN_PROGRESS</option>
                                          <option value="BLOCKED">BLOCKED</option>
                                          <option value="DONE">DONE</option>
                                        </select>
                                      </div>
                                    )}
                                  </div>
                                ))}
                                {(tasksByCase[caseItem.id] || []).length === 0 && (
                                  <div className="text-sm text-gray-400">No tasks created yet.</div>
                                )}
                              </div>

                              {canWriteCase && caseItem.status !== 'ARCHIVED' && (
                                <div className="grid gap-2 border border-dark-100 rounded p-3 bg-dark-100/30">
                                  <input
                                    type="text"
                                    value={taskTitleByCase[caseItem.id] || ''}
                                    onChange={(e) =>
                                      setTaskTitleByCase((prev) => ({
                                        ...prev,
                                        [caseItem.id]: e.target.value,
                                      }))
                                    }
                                    placeholder="Task title"
                                    className="input-field"
                                    disabled={caseActionId === caseItem.id}
                                  />
                                  <textarea
                                    value={taskDescriptionByCase[caseItem.id] || ''}
                                    onChange={(e) =>
                                      setTaskDescriptionByCase((prev) => ({
                                        ...prev,
                                        [caseItem.id]: e.target.value,
                                      }))
                                    }
                                    rows={2}
                                    placeholder="Task description (optional)"
                                    className="input-field resize-y"
                                    disabled={caseActionId === caseItem.id}
                                  />
                                  <select
                                    value={taskAssigneeByCase[caseItem.id] || ''}
                                    onChange={(e) =>
                                      setTaskAssigneeByCase((prev) => ({
                                        ...prev,
                                        [caseItem.id]: e.target.value,
                                      }))
                                    }
                                    className="input-field"
                                    disabled={caseActionId === caseItem.id}
                                  >
                                    <option value="">-- Unassigned --</option>
                                    {taskAssignableUsers.map((userOption) => (
                                      <option key={userOption.id} value={userOption.id}>
                                        {userOption.label}
                                      </option>
                                    ))}
                                  </select>
                                  <input
                                    type="datetime-local"
                                    value={taskDueByCase[caseItem.id] || ''}
                                    onChange={(e) =>
                                      setTaskDueByCase((prev) => ({
                                        ...prev,
                                        [caseItem.id]: e.target.value,
                                      }))
                                    }
                                    className="input-field"
                                    disabled={caseActionId === caseItem.id}
                                  />
                                  <button
                                    onClick={() => handleCreateTask(caseItem.id)}
                                    className={caseActionId === caseItem.id ? 'btn-primary btn-disabled' : 'btn-primary'}
                                    disabled={caseActionId === caseItem.id || !(taskTitleByCase[caseItem.id] || '').trim()}
                                  >
                                    Create Task
                                  </button>
                                </div>
                              )}
                            </div>
                          </>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </Layout>
  );
};

export default Cases;
