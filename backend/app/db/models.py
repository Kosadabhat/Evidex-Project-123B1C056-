from sqlalchemy import Column, String, Boolean, DateTime, Text, BigInteger, ForeignKey, Float, Integer, UniqueConstraint, event
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.ext.declarative import declarative_base
from datetime import datetime
import uuid

Base = declarative_base()

class User(Base):
    __tablename__ = "users"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username = Column(String(50), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(50), nullable=False, default="user")
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

class AuditLog(Base):
    __tablename__ = "audit_logs"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), nullable=True, index=True)
    action = Column(String(100), nullable=False, index=True)
    resource_type = Column(String(50), nullable=True)
    resource_id = Column(String(255), nullable=True)
    details = Column(Text, nullable=True)
    ip_address = Column(String(50), nullable=True)
    user_agent = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    prev_hash = Column(String(64), nullable=True)
    curr_hash = Column(String(64), nullable=False)
    
    def __repr__(self):
        return f"<AuditLog {self.action} by {self.user_id} at {self.timestamp}>"

class Evidence(Base):
    __tablename__ = "evidence"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    filename = Column(String(255), nullable=False)
    file_type = Column(String(100), nullable=False)
    file_size = Column(BigInteger, nullable=False)
    sha256_hash = Column(String(64), nullable=False, index=True, unique=True)
    encrypted = Column(Boolean, default=True, nullable=False)
    uploaded_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    storage_path = Column(String(500), nullable=False)
    # Lifecycle management fields
    status = Column(String(50), nullable=False, default="ACTIVE", index=True)  # ACTIVE, SEALED, ARCHIVED, LEGAL_HOLD, DELETED
    status_updated_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    retention_until = Column(DateTime, nullable=True)  # Retention policy date
    
    def __repr__(self):
        return f"<Evidence {self.filename} uploaded by {self.uploaded_by}>"


class EvidenceHashRecord(Base):
    """Algorithm-specific evidence hash records used for migration and agility."""

    __tablename__ = "evidence_hash_records"
    __table_args__ = (
        UniqueConstraint("evidence_id", "algorithm_id", name="uq_evidence_hash_records_evidence_algorithm"),
    )

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id"), nullable=False, index=True)
    algorithm_id = Column(String(80), nullable=False, index=True)
    hash_value = Column(String(128), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f"<EvidenceHashRecord evidence={self.evidence_id} algorithm={self.algorithm_id}>"

class CustodyLog(Base):
    __tablename__ = "custody_logs"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id"), nullable=False, index=True)
    action = Column(String(50), nullable=False, index=True)  # UPLOAD, VIEW, TRANSFER, VERIFY
    performed_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    prev_hash = Column(String(64), nullable=True)
    curr_hash = Column(String(64), nullable=False)
    signature = Column(Text, nullable=True)
    signature_key_id = Column(String(100), nullable=True, index=True)
    
    def __repr__(self):
        return f"<CustodyLog {self.action} on {self.evidence_id} by {self.performed_by}>"

class Case(Base):
    __tablename__ = "cases"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(50), nullable=False, default="OPEN", index=True)  # OPEN, CLOSED, ARCHIVED
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    def __repr__(self):
        return f"<Case {self.title} - {self.status}>"

class CaseAssignment(Base):
    __tablename__ = "case_assignments"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id = Column(UUID(as_uuid=True), ForeignKey("cases.id"), nullable=False, index=True)
    investigator_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    assigned_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    def __repr__(self):
        return f"<CaseAssignment case={self.case_id} investigator={self.investigator_id}>"

class CaseEvidence(Base):
    __tablename__ = "case_evidence"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id = Column(UUID(as_uuid=True), ForeignKey("cases.id"), nullable=False, index=True)
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id"), nullable=False, index=True)
    linked_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    linked_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    
    def __repr__(self):
        return f"<CaseEvidence case={self.case_id} evidence={self.evidence_id}>"

class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True)  # Nullable for system alerts
    alert_type = Column(String(100), nullable=False, index=True)  # BRUTE_FORCE, MASS_EVIDENCE_ACCESS, etc.
    severity = Column(String(20), nullable=False, index=True)  # LOW, MEDIUM, HIGH, CRITICAL
    description = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    resolved = Column(Boolean, default=False, nullable=False, index=True)
    resolved_at = Column(DateTime, nullable=True)
    
    def __repr__(self):
        return f"<SecurityAlert {self.alert_type} - {self.severity} - {'Resolved' if self.resolved else 'Open'}>"


class SecurityAlertRule(Base):
    """Custom alert rule configuration managed by administrators."""

    __tablename__ = "security_alert_rules"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(120), nullable=False, unique=True, index=True)
    description = Column(Text, nullable=True)
    alert_type = Column(String(100), nullable=True, index=True)
    severity = Column(String(20), nullable=True, index=True)
    keyword = Column(String(160), nullable=True)
    min_occurrences = Column(Integer, nullable=False, default=1)
    window_minutes = Column(Integer, nullable=False, default=60)
    escalate_severity = Column(String(20), nullable=False, default="HIGH")
    enabled = Column(Boolean, nullable=False, default=True, index=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f"<SecurityAlertRule {self.name} enabled={self.enabled}>"


class SecurityAlertIncidentLink(Base):
    """Maps security alerts to incident workflow references."""

    __tablename__ = "security_alert_incident_links"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    alert_id = Column(UUID(as_uuid=True), ForeignKey("security_alerts.id"), nullable=False, unique=True, index=True)
    incident_reference = Column(String(120), nullable=False, index=True)
    incident_status = Column(String(40), nullable=False, default="OPEN", index=True)
    linked_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    linked_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    notes = Column(Text, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f"<SecurityAlertIncidentLink alert={self.alert_id} incident={self.incident_reference}>"


class Incident(Base):
    """Incident response case created from security alerts or manually by admins."""

    __tablename__ = "incidents"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_reference = Column(String(120), nullable=False, unique=True, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False, index=True)  # LOW, MEDIUM, HIGH, CRITICAL
    status = Column(String(40), nullable=False, default="OPEN", index=True)  # OPEN, TRIAGED, INVESTIGATING, CONTAINED, CLOSED
    source_alert_id = Column(UUID(as_uuid=True), ForeignKey("security_alerts.id"), nullable=True, index=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True)
    assigned_to = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True)
    auto_generated = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    closed_at = Column(DateTime, nullable=True)
    closed_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True)

    def __repr__(self):
        return f"<Incident ref={self.incident_reference} severity={self.severity} status={self.status}>"


class IncidentEvent(Base):
    """Signed incident timeline event used for response notes and transitions."""

    __tablename__ = "incident_events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id = Column(UUID(as_uuid=True), ForeignKey("incidents.id"), nullable=False, index=True)
    event_type = Column(String(60), nullable=False, index=True)  # CREATED, STATUS_UPDATED, ASSIGNED, NOTE, BUNDLE_EXPORTED
    actor_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True)
    notes = Column(Text, nullable=True)
    signature = Column(Text, nullable=False)
    signature_key_id = Column(String(100), nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f"<IncidentEvent incident={self.incident_id} type={self.event_type}>"


class IncidentAssignment(Base):
    """Assignment history for incident responder ownership changes."""

    __tablename__ = "incident_assignments"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id = Column(UUID(as_uuid=True), ForeignKey("incidents.id"), nullable=False, index=True)
    assigned_to = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    assigned_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    assigned_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    notes = Column(Text, nullable=True)

    def __repr__(self):
        return f"<IncidentAssignment incident={self.incident_id} assigned_to={self.assigned_to}>"

class TemporaryPrivilege(Base):
    """
    Temporary privilege elevation (Just-In-Time Access)
    
    Enables time-limited privilege escalation for specific tasks.
    All elevations expire automatically and are fully audited.
    
    Zero Trust Principle:
    - No permanent elevated access
    - Time-bound permissions
    - Explicit grant and revocation
    - Full audit trail
    """
    __tablename__ = "temporary_privileges"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    elevated_role = Column(String(50), nullable=False)  # TEMP_ADMIN, TEMP_AUDITOR, etc.
    granted_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    granted_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False, index=True)
    revoked = Column(Boolean, default=False, nullable=False, index=True)
    revoked_at = Column(DateTime, nullable=True)
    revoked_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    reason = Column(Text, nullable=True)  # Why was elevation granted
    
    def __repr__(self):
        return f"<TemporaryPrivilege user={self.user_id} role={self.elevated_role} expires={self.expires_at}>"

class RiskScore(Base):
    """
    User risk scoring for insider threat detection
    
    Tracks behavioral patterns to detect anomalous activity:
    - Evidence access patterns
    - Verification frequency
    - Off-hours activity
    - Unusual actions
    
    Zero Trust Principle:
    - Continuous verification
    - Behavioral analytics
    - Early detection of misuse
    - Explainable scoring
    """
    __tablename__ = "risk_scores"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, unique=True, index=True)
    score = Column(Float, nullable=False, default=0.0)  # 0.0 (low risk) to 100.0 (high risk)
    last_updated = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    # Behavioral metrics (rolling window)
    evidence_views_24h = Column(Integer, default=0, nullable=False)
    evidence_verifications_24h = Column(Integer, default=0, nullable=False)
    case_accesses_24h = Column(Integer, default=0, nullable=False)
    failed_auths_24h = Column(Integer, default=0, nullable=False)
    off_hours_actions_7d = Column(Integer, default=0, nullable=False)
    
    # Anomaly flags
    high_volume_access = Column(Boolean, default=False, nullable=False)
    unusual_hours = Column(Boolean, default=False, nullable=False)
    frequent_failures = Column(Boolean, default=False, nullable=False)
    
    def __repr__(self):
        return f"<RiskScore user={self.user_id} score={self.score}>"

class AuthenticationSession(Base):
    """
    Track authentication freshness for zero trust re-authentication
    
    Records when users authenticate to enforce re-authentication
    for sensitive operations.
    
    Zero Trust Principle:
    - Never trust, always verify
    - Fresh authentication for critical actions
    - Token age validation
    - Session tracking
    """
    __tablename__ = "authentication_sessions"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    authenticated_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    ip_address = Column(String(50), nullable=True)
    user_agent = Column(Text, nullable=True)
    session_token = Column(String(255), nullable=False, index=True)  # JWT token ID
    fresh = Column(Boolean, default=True, nullable=False)  # Fresh auth (password entered) vs refresh
    
    def __repr__(self):
        return f"<AuthenticationSession user={self.user_id} at={self.authenticated_at} fresh={self.fresh}>"


class MfaCredential(Base):
    """TOTP MFA secret and enablement state per user."""

    __tablename__ = "mfa_credentials"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, unique=True, index=True)
    secret = Column(String(64), nullable=False)
    enabled = Column(Boolean, default=False, nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    enabled_at = Column(DateTime, nullable=True)
    last_verified_at = Column(DateTime, nullable=True)

    def __repr__(self):
        return f"<MfaCredential user={self.user_id} enabled={self.enabled}>"


class TokenRevocation(Base):
    """Revoked JWT token hashes for explicit session invalidation."""

    __tablename__ = "token_revocations"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    token_hash = Column(String(64), nullable=False, unique=True, index=True)
    reason = Column(String(64), nullable=False, default="USER_LOGOUT")
    revoked_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f"<TokenRevocation user={self.user_id} reason={self.reason}>"


class UserSessionPolicy(Base):
    """Per-user policy for revoking all prior tokens by issue time."""

    __tablename__ = "user_session_policies"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, unique=True, index=True)
    revoke_before = Column(DateTime, nullable=False, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    def __repr__(self):
        return f"<UserSessionPolicy user={self.user_id} revoke_before={self.revoke_before}>"


class MfaBackupCode(Base):
    """Single-use backup code hashes for MFA recovery."""

    __tablename__ = "mfa_backup_codes"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    code_hash = Column(String(64), nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    used_at = Column(DateTime, nullable=True, index=True)

    def __repr__(self):
        return f"<MfaBackupCode user={self.user_id} used={self.used_at is not None}>"


class PasswordHistory(Base):
    """Historical password hashes for reuse prevention and rotation checks."""

    __tablename__ = "password_history"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f"<PasswordHistory user={self.user_id} at={self.created_at}>"


class EvidenceProvenance(Base):
    """Extended source/provenance metadata captured during evidence intake."""

    __tablename__ = "evidence_provenance"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id"), nullable=False, unique=True, index=True)
    source_system = Column(String(128), nullable=True)
    source_reference = Column(String(255), nullable=True)
    acquisition_method = Column(String(128), nullable=True)
    collector_name = Column(String(120), nullable=True)
    collected_at = Column(DateTime, nullable=True)
    chain_notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    def __repr__(self):
        return f"<EvidenceProvenance evidence={self.evidence_id}>"


class QuarantineRecord(Base):
    """Tracks suspicious uploads that are blocked from normal evidence intake."""

    __tablename__ = "quarantine_records"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    original_filename = Column(String(255), nullable=False)
    file_type = Column(String(100), nullable=False)
    file_size = Column(BigInteger, nullable=False)
    sha256_hash = Column(String(64), nullable=False, index=True)
    severity = Column(String(20), nullable=False, default="SUSPICIOUS")
    reason = Column(Text, nullable=False)
    status = Column(String(50), nullable=False, default="QUARANTINED", index=True)
    storage_path = Column(String(500), nullable=False)
    uploaded_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    reviewed_at = Column(DateTime, nullable=True)
    reviewed_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True)
    review_notes = Column(Text, nullable=True)

    def __repr__(self):
        return f"<QuarantineRecord {self.original_filename} status={self.status}>"


class EvidenceEncryptionKey(Base):
    """Stores wrapped per-evidence data encryption keys (envelope encryption)."""

    __tablename__ = "evidence_encryption_keys"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id"), nullable=False, unique=True, index=True)
    wrapped_data_key = Column(Text, nullable=False)
    wrapping_key_id = Column(String(100), nullable=False, index=True)
    algorithm = Column(String(50), nullable=False, default="AES-256-GCM")
    version = Column(Integer, nullable=False, default=1)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    rotated_at = Column(DateTime, nullable=True)

    def __repr__(self):
        return f"<EvidenceEncryptionKey evidence={self.evidence_id} key_id={self.wrapping_key_id} version={self.version}>"


class KeyAccessAudit(Base):
    """Tracks key wrapping/unwrapping operations for security monitoring and forensics."""

    __tablename__ = "key_access_audit"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id"), nullable=True, index=True)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True)
    wrapping_key_id = Column(String(100), nullable=False, index=True)
    action = Column(String(80), nullable=False, index=True)
    success = Column(Boolean, nullable=False, default=True, index=True)
    details = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f"<KeyAccessAudit action={self.action} key_id={self.wrapping_key_id} success={self.success}>"


class KeyRecoveryEvent(Base):
    """Governance record for emergency key recovery (break-glass) operations."""

    __tablename__ = "key_recovery_events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id"), nullable=False, index=True)
    requested_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    reason = Column(Text, nullable=False)
    ticket_reference = Column(String(120), nullable=False, index=True)
    status = Column(String(40), nullable=False, default="EXECUTED", index=True)
    recovery_method = Column(String(100), nullable=False)
    key_id_before = Column(String(100), nullable=True)
    key_id_after = Column(String(100), nullable=True)
    version_before = Column(Integer, nullable=True)
    version_after = Column(Integer, nullable=True)
    details = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    executed_at = Column(DateTime, nullable=True)

    def __repr__(self):
        return f"<KeyRecoveryEvent evidence={self.evidence_id} status={self.status} ticket={self.ticket_reference}>"


class EvidenceDeletionApproval(Base):
    """Approval records required before irreversible evidence deletion."""

    __tablename__ = "evidence_deletion_approvals"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id"), nullable=False, index=True)
    approved_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    reason = Column(Text, nullable=True)
    approved_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f"<EvidenceDeletionApproval evidence={self.evidence_id} by={self.approved_by}>"


class EvidenceKeyDestructionProof(Base):
    """Cryptographic proof record for evidence key destruction events."""

    __tablename__ = "evidence_key_destruction_proofs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id"), nullable=False, index=True)
    destroyed_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    wrapping_key_id = Column(String(100), nullable=True, index=True)
    key_version = Column(Integer, nullable=True)
    proof_hash = Column(String(64), nullable=False, unique=True, index=True)
    details = Column(Text, nullable=True)
    destroyed_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f"<EvidenceKeyDestructionProof evidence={self.evidence_id} proof={self.proof_hash[:12]}>"


class LifecycleAutomationRun(Base):
    """Execution record for automated lifecycle retention enforcement runs."""

    __tablename__ = "lifecycle_automation_runs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    triggered_by = Column(String(40), nullable=False, default="MANUAL", index=True)
    actor_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True)
    status = Column(String(30), nullable=False, default="SUCCESS", index=True)
    dry_run = Column(Boolean, nullable=False, default=True)
    total_due = Column(Integer, nullable=False, default=0)
    archived_count = Column(Integer, nullable=False, default=0)
    skipped_count = Column(Integer, nullable=False, default=0)
    details = Column(Text, nullable=True)
    started_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    completed_at = Column(DateTime, nullable=True)

    def __repr__(self):
        return f"<LifecycleAutomationRun status={self.status} dry_run={self.dry_run} due={self.total_due}>"


class CustodyTransfer(Base):
    """Explicit custody transfer workflow with request and acceptance states."""

    __tablename__ = "custody_transfers"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id"), nullable=False, index=True)
    requested_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    requested_to = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    status = Column(String(30), nullable=False, default="PENDING", index=True)  # PENDING, ACCEPTED, REJECTED, CANCELED
    reason = Column(Text, nullable=True)
    requested_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    responded_at = Column(DateTime, nullable=True, index=True)
    responded_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True)
    response_notes = Column(Text, nullable=True)

    def __repr__(self):
        return f"<CustodyTransfer evidence={self.evidence_id} status={self.status} to={self.requested_to}>"


class IntegrityMonitorRun(Base):
    """Execution record for scheduled integrity monitoring runs."""

    __tablename__ = "integrity_monitor_runs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    profile = Column(String(40), nullable=False, index=True)
    triggered_by = Column(String(40), nullable=False, default="SCHEDULER")
    status = Column(String(30), nullable=False, default="RUNNING", index=True)  # RUNNING, SUCCESS, FAILED
    started_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    completed_at = Column(DateTime, nullable=True, index=True)
    duration_ms = Column(Integer, nullable=True)

    total_selected = Column(Integer, nullable=False, default=0)
    total_checked = Column(Integer, nullable=False, default=0)
    valid_count = Column(Integer, nullable=False, default=0)
    compromised_count = Column(Integer, nullable=False, default=0)
    file_missing_count = Column(Integer, nullable=False, default=0)
    decryption_failed_count = Column(Integer, nullable=False, default=0)
    unknown_count = Column(Integer, nullable=False, default=0)
    retry_count = Column(Integer, nullable=False, default=0)
    error_details = Column(Text, nullable=True)

    def __repr__(self):
        return f"<IntegrityMonitorRun profile={self.profile} status={self.status} started={self.started_at}>"


class EvidenceSealRecord(Base):
    """Evidence-level digital signature and sealing state."""

    __tablename__ = "evidence_seal_records"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id"), nullable=False, unique=True, index=True)
    payload_json = Column(Text, nullable=False)
    payload_signature = Column(Text, nullable=False)
    signature_key_id = Column(String(100), nullable=False, index=True)
    public_key = Column(Text, nullable=False)
    signed_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    signed_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    sealed = Column(Boolean, default=False, nullable=False, index=True)
    sealed_at = Column(DateTime, nullable=True)
    sealed_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True)
    last_verified_at = Column(DateTime, nullable=True, index=True)
    last_verification_valid = Column(Boolean, nullable=True, index=True)
    last_verification_reason = Column(Text, nullable=True)
    tsa_token = Column(Text, nullable=True)
    tsa_message_imprint = Column(String(64), nullable=True, index=True)
    tsa_policy_oid = Column(String(120), nullable=True)
    tsa_serial_number = Column(String(120), nullable=True)
    tsa_generated_at = Column(DateTime, nullable=True)
    tsa_source = Column(String(40), nullable=True, index=True)  # RFC3161, LOCAL_FALLBACK
    tsa_url = Column(String(500), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    def __repr__(self):
        return (
            f"<EvidenceSealRecord evidence={self.evidence_id} sealed={self.sealed} "
            f"signature_key_id={self.signature_key_id}>"
        )


class EvidenceSealApproval(Base):
    """Additional co-signatures required by evidence sealing policy."""

    __tablename__ = "evidence_seal_approvals"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id"), nullable=False, index=True)
    signer_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    signer_role = Column(String(50), nullable=False, index=True)
    payload_signature = Column(Text, nullable=False)
    signature_key_id = Column(String(100), nullable=False, index=True)
    public_key = Column(Text, nullable=False)
    signed_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    signature_valid = Column(Boolean, nullable=False, default=True, index=True)
    verification_reason = Column(Text, nullable=True)
    tsa_token = Column(Text, nullable=True)
    tsa_message_imprint = Column(String(64), nullable=True, index=True)
    tsa_policy_oid = Column(String(120), nullable=True)
    tsa_serial_number = Column(String(120), nullable=True)
    tsa_generated_at = Column(DateTime, nullable=True)
    tsa_source = Column(String(40), nullable=True, index=True)
    tsa_url = Column(String(500), nullable=True)

    def __repr__(self):
        return (
            f"<EvidenceSealApproval evidence={self.evidence_id} signer={self.signer_id} "
            f"role={self.signer_role} valid={self.signature_valid}>"
        )


class CaseNote(Base):
    """Signed investigator/admin case annotation records."""

    __tablename__ = "case_notes"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id = Column(UUID(as_uuid=True), ForeignKey("cases.id"), nullable=False, index=True)
    author_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    note = Column(Text, nullable=False)
    signature = Column(Text, nullable=False)
    signature_key_id = Column(String(100), nullable=False, index=True)
    note_type = Column(String(40), nullable=False, default="GENERAL", index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f"<CaseNote case={self.case_id} author={self.author_id} type={self.note_type}>"


class CaseCollaborationComment(Base):
    """Case collaboration comments for shared investigator/auditor workflows."""

    __tablename__ = "case_collaboration_comments"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id = Column(UUID(as_uuid=True), ForeignKey("cases.id"), nullable=False, index=True)
    author_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    comment = Column(Text, nullable=False)
    signature = Column(Text, nullable=False)
    signature_key_id = Column(String(100), nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f"<CaseCollaborationComment case={self.case_id} author={self.author_id}>"


class CaseCollaborationTask(Base):
    """Collaborative case review/analysis task records."""

    __tablename__ = "case_collaboration_tasks"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id = Column(UUID(as_uuid=True), ForeignKey("cases.id"), nullable=False, index=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    assigned_to = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(40), nullable=False, default="OPEN", index=True)  # OPEN, IN_PROGRESS, BLOCKED, DONE
    due_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    completed_at = Column(DateTime, nullable=True)

    def __repr__(self):
        return f"<CaseCollaborationTask case={self.case_id} status={self.status} title={self.title}>"


class ComplianceControl(Base):
    """Compliance control catalog records (ISO/NIST/GDPR/CJIS mappings)."""

    __tablename__ = "compliance_controls"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    standard = Column(String(80), nullable=False, index=True)
    control_id = Column(String(120), nullable=False, unique=True, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    owner_role = Column(String(50), nullable=False, default="compliance_officer", index=True)
    status = Column(String(30), nullable=False, default="PARTIAL", index=True)  # IMPLEMENTED, PARTIAL, NOT_IMPLEMENTED
    evidence_required = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f"<ComplianceControl {self.control_id} status={self.status}>"


class ComplianceControlMapping(Base):
    """Maps compliance controls to concrete evidence/case/report artifacts."""

    __tablename__ = "compliance_control_mappings"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    control_uuid = Column(UUID(as_uuid=True), ForeignKey("compliance_controls.id"), nullable=False, index=True)
    evidence_id = Column(UUID(as_uuid=True), ForeignKey("evidence.id"), nullable=True, index=True)
    case_id = Column(UUID(as_uuid=True), ForeignKey("cases.id"), nullable=True, index=True)
    report_type = Column(String(80), nullable=True, index=True)
    report_reference = Column(String(255), nullable=True)
    mapping_status = Column(String(30), nullable=False, default="LINKED", index=True)  # LINKED, VERIFIED, EXCEPTION
    mapped_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f"<ComplianceControlMapping control={self.control_uuid} status={self.mapping_status}>"


class SecurityPolicyChangeRequest(Base):
    """Pending/approved/rejected policy updates for governed security controls."""

    __tablename__ = "security_policy_change_requests"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    policy_name = Column(String(80), nullable=False, index=True)
    proposed_payload = Column(Text, nullable=False)
    reason = Column(Text, nullable=False)
    status = Column(String(30), nullable=False, default="PENDING", index=True)  # PENDING, APPROVED, REJECTED
    requested_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    requested_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    reviewed_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True)
    reviewed_at = Column(DateTime, nullable=True, index=True)
    review_note = Column(Text, nullable=True)

    def __repr__(self):
        return f"<SecurityPolicyChangeRequest policy={self.policy_name} status={self.status}>"


class SecurityPolicyVersion(Base):
    """Versioned approved policy snapshots for runtime and audit replay."""

    __tablename__ = "security_policy_versions"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    policy_name = Column(String(80), nullable=False, index=True)
    version_number = Column(Integer, nullable=False, index=True)
    policy_payload = Column(Text, nullable=False)
    change_request_id = Column(UUID(as_uuid=True), ForeignKey("security_policy_change_requests.id"), nullable=True, index=True)
    approved_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True)
    approved_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    approval_note = Column(Text, nullable=True)

    def __repr__(self):
        return f"<SecurityPolicyVersion policy={self.policy_name} version={self.version_number}>"


@event.listens_for(CustodyLog, "before_update")
def _prevent_custody_log_update(mapper, connection, target):
    raise ValueError("CustodyLog records are append-only and cannot be updated")


@event.listens_for(CustodyLog, "before_delete")
def _prevent_custody_log_delete(mapper, connection, target):
    raise ValueError("CustodyLog records are append-only and cannot be deleted")


@event.listens_for(AuditLog, "before_update")
def _prevent_audit_log_update(mapper, connection, target):
    raise ValueError("AuditLog records are append-only and cannot be updated")


@event.listens_for(AuditLog, "before_delete")
def _prevent_audit_log_delete(mapper, connection, target):
    raise ValueError("AuditLog records are append-only and cannot be deleted")
