/**
 * Shared TypeScript types for EVIDEX
 */

/**
 * User role types
 */
export type UserRole = 'admin' | 'investigator' | 'auditor' | 'compliance_officer';

/**
 * User interface
 */
export interface User {
  id: string;
  username: string;
  email: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
}

/**
 * Evidence interface
 */
export interface Evidence {
  id: string;
  filename: string;
  file_type: string;
  file_size: number;
  sha256_hash: string;
  encrypted: boolean;
  uploaded_by: string;
  created_at: string;
  storage_path: string;
}

/**
 * Case interface
 */
export interface Case {
  id: string;
  title: string;
  description: string;
  status: 'OPEN' | 'CLOSED' | 'ARCHIVED';
  created_by: string;
  created_at: string;
}

/**
 * Case with evidence count
 */
export interface CaseWithEvidence extends Case {
  evidence_count?: number;
}

/**
 * Alert severity levels
 */
export type AlertSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface AlertIncidentLink {
  id: string;
  alert_id: string;
  incident_reference: string;
  incident_status: string;
  linked_by: string;
  linked_at: string;
  notes?: string;
  updated_at: string;
}

/**
 * Security Alert interface
 */
export interface Alert {
  id: string;
  user_id?: string;
  alert_type: string;
  severity: AlertSeverity;
  description: string;
  created_at: string;
  resolved: boolean;
  resolved_at?: string;
  incident_link?: AlertIncidentLink;
}

export type IncidentSeverity = AlertSeverity;
export type IncidentStatus = 'OPEN' | 'TRIAGED' | 'INVESTIGATING' | 'CONTAINED' | 'CLOSED';

export interface Incident {
  id: string;
  incident_reference: string;
  title: string;
  description: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  source_alert_id?: string;
  created_by?: string;
  assigned_to?: string;
  auto_generated: boolean;
  created_at: string;
  updated_at: string;
  closed_at?: string;
  closed_by?: string;
}

export interface IncidentEvent {
  id: string;
  incident_id: string;
  event_type: string;
  actor_id?: string;
  notes?: string;
  signature: string;
  signature_key_id: string;
  created_at: string;
}

export interface IncidentAssignment {
  id: string;
  incident_id: string;
  assigned_to: string;
  assigned_by: string;
  assigned_at: string;
  notes?: string;
}

export interface IncidentDetail {
  incident: Incident;
  events: IncidentEvent[];
  assignments: IncidentAssignment[];
}

export interface IncidentBundle {
  incident: Incident;
  linked_alert_ids: string[];
  related_evidence_ids: string[];
  related_case_ids: string[];
  timeline: IncidentEvent[];
  generated_at: string;
}

/**
 * Custody log entry
 */
export interface CustodyLog {
  id: string;
  evidence_id: string;
  action: string;
  performed_by: string;
  timestamp: string;
  details?: string;
  previous_hash?: string;
  current_hash: string;
}

/**
 * Custody timeline response
 */
export interface CustodyTimeline {
  evidence_id: string;
  chain_valid: boolean;
  custody_events: CustodyLog[];
}

/**
 * Integrity verification response
 */
export interface IntegrityVerification {
  evidence_id: string;
  original_hash: string | null;
  computed_hash: string | null;
  integrity_status: 'VALID' | 'COMPROMISED' | 'FILE_MISSING' | 'DECRYPTION_FAILED';
  verification_timestamp: string;
  file_size: number | null;
  error: string | null;
}

/**
 * Report interface
 */
export interface Report {
  id: string;
  report_type: string;
  created_by: string;
  created_at: string;
  data: Record<string, unknown>;
}

/**
 * Audit log entry
 */
export interface AuditLog {
  id: string;
  action: string;
  user_id?: string;
  resource_type: string;
  resource_id?: string;
  ip_address?: string;
  user_agent?: string;
  timestamp: string;
  details?: string;
  previous_hash?: string;
  current_hash: string;
}
