"""
Pydantic schemas for zero trust security features

Phase 10: Zero Trust Security Hardening
"""

from pydantic import BaseModel, ConfigDict, Field
from datetime import datetime
from typing import Optional, List, Dict
from uuid import UUID

# ============================================================================
# TEMPORARY PRIVILEGE SCHEMAS
# ============================================================================

class PrivilegeGrantRequest(BaseModel):
    """Request to grant temporary privilege"""
    target_user_id: UUID = Field(..., description="User receiving privilege")
    elevated_role: str = Field(..., description="Role to grant (TEMP_ADMIN, TEMP_AUDITOR, etc.)")
    duration_minutes: int = Field(15, ge=5, le=60, description="Duration in minutes (5-60)")
    reason: Optional[str] = Field(None, description="Reason for granting privilege")

class PrivilegeResponse(BaseModel):
    """Temporary privilege response"""
    id: UUID
    user_id: UUID
    elevated_role: str
    granted_by: UUID
    granted_at: datetime
    expires_at: datetime
    revoked: bool
    revoked_at: Optional[datetime]
    revoked_by: Optional[UUID]
    reason: Optional[str]
    
    model_config = ConfigDict(from_attributes=True)

class ActivePrivilegesResponse(BaseModel):
    """List of active privileges"""
    count: int
    privileges: List[PrivilegeResponse]

# ============================================================================
# RISK SCORING SCHEMAS
# ============================================================================

class RiskScoreResponse(BaseModel):
    """User risk score response"""
    user_id: UUID
    score: float = Field(..., ge=0.0, le=100.0, description="Risk score (0-100)")
    level: str = Field(..., description="Risk level: LOW, MEDIUM, HIGH, CRITICAL")
    last_updated: datetime
    
    # Behavioral metrics
    evidence_views_24h: int
    evidence_verifications_24h: int
    case_accesses_24h: int
    failed_auths_24h: int
    off_hours_actions_7d: int
    
    # Anomaly flags
    high_volume_access: bool
    unusual_hours: bool
    frequent_failures: bool

class RiskScoreExplanation(BaseModel):
    """Detailed risk score explanation"""
    user_id: str
    score: float
    level: str
    last_updated: str
    factors: List[str]
    explanation: str
    metrics: Dict[str, float]
    peer_context: Dict[str, float]
    confidence_score: float
    policy_snapshot: Dict[str, float]


class RiskPolicyUpdateRequest(BaseModel):
    """Runtime risk policy patch payload"""
    updates: Dict[str, float]


class RiskPolicyResponse(BaseModel):
    """Runtime risk policy response"""
    policy: Dict[str, float]
    changed_keys: List[str] = []

class HighRiskUsersResponse(BaseModel):
    """List of high-risk users"""
    count: int
    threshold: float
    users: List[RiskScoreResponse]

# ============================================================================
# CONTEXT VALIDATION SCHEMAS
# ============================================================================

class ContextValidationResponse(BaseModel):
    """Context validation result"""
    off_hours: bool
    high_frequency: bool
    ip_change: bool
    context_is_normal: bool
    warnings: List[str] = []

class ReAuthRequiredResponse(BaseModel):
    """Re-authentication required response"""
    required: bool = True
    message: str
    max_age_minutes: int

# ============================================================================
# SECURITY CONFIGURATION SCHEMAS
# ============================================================================

class HashAlgorithmConfig(BaseModel):
    """Hash algorithm configuration"""
    name: str
    algorithm: str
    version: int
    key_size: int
    active: bool
    description: str

class SecurityConfigResponse(BaseModel):
    """Security configuration export"""
    hash_algorithms: Dict[str, HashAlgorithmConfig]
    current_hash_algorithm: str
    retention_policy: Dict[str, int]
    zero_trust: Dict[str, int]
    privilege_elevation: Dict[str, int]
    risk_scoring: Dict[str, int]


# ============================================================================
# POLICY GOVERNANCE SCHEMAS (MODULE 16)
# ============================================================================

class PolicyChangeRequestCreate(BaseModel):
    """Create a pending policy change request."""

    updates: Dict[str, float]
    reason: str = Field(..., min_length=8, max_length=2000)


class PolicyChangeReviewRequest(BaseModel):
    """Approve/reject policy change request with optional review note."""

    review_note: Optional[str] = Field(default=None, max_length=2000)


class SecurityPolicySnapshotResponse(BaseModel):
    """Active policy snapshot (persisted version or defaults)."""

    policy_name: str
    active_version: int
    source: str
    payload: Dict[str, float]
    approved_at: Optional[datetime] = None
    approved_by: Optional[UUID] = None


class PolicyVersionResponse(BaseModel):
    """Approved policy version history item."""

    id: UUID
    policy_name: str
    version_number: int
    payload: Dict[str, float]
    change_request_id: Optional[UUID] = None
    approved_by: UUID
    approved_at: datetime
    approval_note: Optional[str] = None


class PolicyChangeRequestResponse(BaseModel):
    """Policy change request history item."""

    id: UUID
    policy_name: str
    proposed_payload: Dict[str, float]
    reason: str
    status: str
    requested_by: UUID
    requested_at: datetime
    reviewed_by: Optional[UUID] = None
    reviewed_at: Optional[datetime] = None
    review_note: Optional[str] = None


class PolicyApprovalResponse(BaseModel):
    """Approval result payload containing request and created version."""

    request: PolicyChangeRequestResponse
    version: PolicyVersionResponse
    applied_payload: Dict[str, float]


class HashMigrationStartRequest(BaseModel):
    """Start dual-hash migration with selected secondary algorithm."""

    migration_algorithm: str


class HashMigrationBackfillRequest(BaseModel):
    """Run backfill batch to populate secondary migration hashes."""

    limit: int = Field(default=250, ge=1, le=2000)


class HashMigrationStatusResponse(BaseModel):
    """Runtime status for dual-hash migration orchestration."""

    enabled: bool
    current_algorithm: str
    migration_algorithm: str
    total_evidence: int
    migrated_evidence: int
    pending_evidence: int
    coverage_percent: float
    supported_algorithms: List[str]


class HashMigrationBackfillResponse(BaseModel):
    """Backfill execution result with updated migration status."""

    processed: int
    stored: int
    failed: int
    errors: List[str] = Field(default_factory=list)
    status: HashMigrationStatusResponse
