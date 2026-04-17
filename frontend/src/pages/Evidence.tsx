/**
 * Evidence Management Page - EVIDEX
 *
 * Manage digital evidence:
 * - Upload evidence (investigator)
 * - View evidence metadata
 * - Verify integrity
 * - Download evidence
 * - Archive/delete (admin)
 */

import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/useAuth';
import Layout from '../components/Layout';
import {
  uploadEvidence,
  listEvidence,
  verifyEvidence
} from '../api/evidence.api';
import type { Evidence as EvidenceType, IntegrityVerificationResponse } from '../api/evidence.api';

type ApiError = {
  response?: {
    status?: number;
    data?: {
      detail?: unknown;
    };
  };
};

const getStatusCode = (err: unknown): number | undefined => {
  const apiError = err as ApiError;
  return apiError.response?.status;
};

const getErrorDetail = (err: unknown): string | undefined => {
  const apiError = err as ApiError;
  const detail = apiError.response?.data?.detail;
  return typeof detail === 'string' ? detail : undefined;
};

const Evidence: React.FC = () => {
  const navigate = useNavigate();
  const { logout } = useAuth();

  // State management
  const [evidenceList, setEvidenceList] = useState<EvidenceType[]>([]);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isUploading, setIsUploading] = useState(false);
  const [isLoadingList, setIsLoadingList] = useState(true);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadSuccess, setUploadSuccess] = useState<string | null>(null);
  const [verifyingIds, setVerifyingIds] = useState<Set<string>>(new Set());
  const [verificationResults, setVerificationResults] = useState<Map<string, IntegrityVerificationResponse>>(new Map());

  /**
   * Load all evidence from backend
   */
  const loadEvidenceList = useCallback(async () => {
    setIsLoadingList(true);
    try {
      const data = await listEvidence();
      setEvidenceList(data);
    } catch (err: unknown) {
      console.error('Error loading evidence:', err);
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/');
      }
    } finally {
      setIsLoadingList(false);
    }
  }, [logout, navigate]);

  // Load evidence list on component mount
  useEffect(() => {
    loadEvidenceList();
  }, [loadEvidenceList]);

  /**
   * Handle file selection
   */
  const handleFileSelect = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (file) {
      setSelectedFile(file);
      setUploadError(null);
      setUploadSuccess(null);
    }
  };

  /**
   * Handle evidence upload
   */
  const handleUpload = async () => {
    if (!selectedFile) {
      setUploadError('Please select a file first');
      return;
    }

    setIsUploading(true);
    setUploadError(null);
    setUploadSuccess(null);

    try {
      const result = await uploadEvidence(selectedFile);
      if (result.quarantined) {
        setUploadError(
          `Upload quarantined (${result.quarantine_severity ?? 'SUSPICIOUS'}): ` +
          `${result.quarantine_reason ?? 'Potential malware indicators detected'}`
        );
      } else {
        setUploadSuccess(`File uploaded successfully: ${result.filename}`);
      }
      setSelectedFile(null);

      // Reset file input
      const fileInput = document.getElementById('file-input') as HTMLInputElement;
      if (fileInput) fileInput.value = '';

      // Reload evidence list
      await loadEvidenceList();
    } catch (err: unknown) {
      const statusCode = getStatusCode(err);
      if (statusCode) {
        if (statusCode === 401) {
          logout();
          navigate('/');
        } else if (statusCode === 400) {
          const detail = getErrorDetail(err);
          setUploadError(detail ?? 'Upload failed. Check file type and size.');
        } else {
          setUploadError('Upload failed. Please try again.');
        }
      } else {
        setUploadError('Cannot connect to server.');
      }
      console.error('Upload error:', err);
    } finally {
      setIsUploading(false);
    }
  };

  /**
   * Handle evidence verification
   */
  const handleVerify = async (evidenceId: string) => {
    setVerifyingIds(prev => new Set(prev).add(evidenceId));

    try {
      const result = await verifyEvidence(evidenceId);
      setVerificationResults(prev => new Map(prev).set(evidenceId, result));
    } catch (err: unknown) {
      console.error('Verification error:', err);
      if (getStatusCode(err) === 401) {
        logout();
        navigate('/');
      }
    } finally {
      setVerifyingIds(prev => {
        const newSet = new Set(prev);
        newSet.delete(evidenceId);
        return newSet;
      });
    }
  };

  /**
   * Format file size
   */
  const formatFileSize = (bytes: number): string => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  /**
   * Format date
   */
  const formatDate = (dateString: string): string => {
    const date = new Date(dateString);
    return date.toLocaleString();
  };

  /**
   * Get status badge class
   */
  const getStatusBadgeClass = (status: string): string => {
    switch (status) {
      case 'VALID': return 'badge-success';
      case 'COMPROMISED': return 'badge-error';
      case 'FILE_MISSING': return 'badge-warning';
      case 'DECRYPTION_FAILED': return 'badge-error';
      default: return 'badge bg-dark-200 text-gray-400';
    }
  };

  return (
    <Layout>
      <div className="p-8">
        <div className="section-header">
          <h1 className="section-title mb-2">Evidence Management</h1>
          <p className="text-gray-400">
            Upload, verify, and manage digital evidence files
          </p>
        </div>

        {/* Upload Section */}
        <div className="card mb-8 border-2 border-primary-500/20">
          <h2 className="mt-0 text-gray-200 mb-6">Upload Evidence</h2>

          <div className="mb-6">
            <input
              id="file-input"
              type="file"
              onChange={handleFileSelect}
              disabled={isUploading}
              className="input-field"
            />
            {selectedFile && (
              <div className="mt-3 text-gray-400 text-sm">
                Selected: <span className="text-gray-300 font-semibold">{selectedFile.name}</span> ({formatFileSize(selectedFile.size)})
              </div>
            )}
          </div>

          <button
            onClick={handleUpload}
            disabled={!selectedFile || isUploading}
            className={selectedFile && !isUploading ? 'btn-primary' : 'btn-primary btn-disabled'}
          >
            {isUploading ? 'Uploading...' : 'Upload Evidence'}
          </button>

          {uploadSuccess && (
            <div className="alert-success mt-6">
              {uploadSuccess}
            </div>
          )}

          {uploadError && (
            <div className="alert-error mt-6">
              {uploadError}
            </div>
          )}
        </div>

        {/* Evidence List Section */}
        <div>
          <div className="flex justify-between items-center mb-6">
            <h2 className="m-0 text-gray-200">Evidence Files</h2>
            <button
              onClick={loadEvidenceList}
              disabled={isLoadingList}
              className={isLoadingList ? 'btn-secondary btn-disabled' : 'btn-secondary'}
            >
              {isLoadingList ? 'Loading...' : '↻ Refresh'}
            </button>
          </div>

          {isLoadingList ? (
            <div className="text-center py-12 text-gray-400">
              Loading evidence files...
            </div>
          ) : evidenceList.length === 0 ? (
            <div className="text-center py-16 card text-gray-400">
              No evidence files uploaded yet. Upload your first file above.
            </div>
          ) : (
            <div className="overflow-x-auto rounded-lg">
              <table className="table-dark">
                <thead>
                  <tr>
                    <th>Filename</th>
                    <th>Type</th>
                    <th>Size</th>
                    <th>SHA-256 Hash</th>
                    <th>Uploaded</th>
                    <th className="text-center">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {evidenceList.map((evidence) => {
                    const verificationResult = verificationResults.get(evidence.id);
                    const isVerifying = verifyingIds.has(evidence.id);

                    return (
                      <tr key={evidence.id}>
                        <td className="font-semibold text-gray-200">{evidence.filename}</td>
                        <td className="text-sm text-gray-400">
                          {evidence.file_type}
                        </td>
                        <td className="text-gray-300">{formatFileSize(evidence.file_size)}</td>
                        <td className="text-xs font-mono text-primary-400">
                          {evidence.sha256_hash.substring(0, 16)}...
                        </td>
                        <td className="text-sm text-gray-400">
                          {formatDate(evidence.created_at)}
                        </td>
                        <td className="text-center">
                          <button
                            onClick={() => handleVerify(evidence.id)}
                            disabled={isVerifying}
                            className={isVerifying ? 'btn-success btn-disabled text-sm' : 'btn-success text-sm'}
                          >
                            {isVerifying ? 'Verifying...' : 'Verify'}
                          </button>

                          {verificationResult && (
                            <div className="mt-2">
                              <span className={getStatusBadgeClass(verificationResult.integrity_status)}>
                                {verificationResult.integrity_status}
                              </span>
                            </div>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </Layout>
  );
};

export default Evidence;
