"""Pydantic schemas for evidence"""
from pydantic import BaseModel, Field, ConfigDict
from datetime import datetime
from uuid import UUID
from typing import Optional, Literal, List

class EvidenceUploadResponse(BaseModel):
    """Response after successful evidence upload"""
    id: Optional[UUID] = None
    filename: str
    file_type: str
    file_size: int
    sha256_hash: str
    encrypted: bool
    uploaded_by: Optional[UUID] = None
    created_at: datetime
    status: str = "UPLOADED"
    quarantined: bool = False
    quarantine_id: Optional[UUID] = None
    quarantine_reason: Optional[str] = None
    quarantine_severity: Optional[str] = None
    
    model_config = ConfigDict(from_attributes=True)

class EvidenceResponse(BaseModel):
    """Detailed evidence information"""
    id: UUID
    filename: str
    file_type: str
    file_size: int
    sha256_hash: str
    encrypted: bool
    uploaded_by: UUID
    created_at: datetime
    storage_path: str
    
    model_config = ConfigDict(from_attributes=True)

class IntegrityVerificationResponse(BaseModel):
    """Response after integrity verification"""
    evidence_id: str
    original_hash: Optional[str]
    computed_hash: Optional[str]
    integrity_status: str
    verification_timestamp: datetime
    file_size: Optional[int]
    primary_algorithm: Optional[str] = None
    secondary_algorithm: Optional[str] = None
    secondary_original_hash: Optional[str] = None
    secondary_computed_hash: Optional[str] = None
    secondary_status: Optional[str] = None
    dual_hash_enabled: bool = False
    error: Optional[str] = None
    
    model_config = ConfigDict(from_attributes=True)


class EvidenceProvenanceResponse(BaseModel):
    evidence_id: UUID
    source_system: Optional[str] = None
    source_reference: Optional[str] = None
    acquisition_method: Optional[str] = None
    collector_name: Optional[str] = None
    collected_at: Optional[datetime] = None
    chain_notes: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class QuarantineRecordResponse(BaseModel):
    id: UUID
    original_filename: str
    file_type: str
    file_size: int
    sha256_hash: str
    severity: str
    reason: str
    status: str
    storage_path: str
    uploaded_by: UUID
    created_at: datetime
    reviewed_at: Optional[datetime] = None
    reviewed_by: Optional[UUID] = None
    review_notes: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class QuarantineStatusUpdateRequest(BaseModel):
    status: Literal["REJECTED", "RELEASED_FALSE_POSITIVE"]
    review_notes: Optional[str] = Field(default=None, max_length=500)


class KeyRotationResponse(BaseModel):
    evidence_id: UUID
    key_id: str
    algorithm: str
    version: int
    rotated_at: datetime


class BreakGlassKeyRecoveryRequest(BaseModel):
    reason: str = Field(..., min_length=12, max_length=500)
    ticket_reference: str = Field(..., min_length=6, max_length=120)


class BreakGlassKeyRecoveryResponse(BaseModel):
    event_id: UUID
    evidence_id: UUID
    status: str
    recovery_performed: bool
    key_id_before: Optional[str] = None
    key_id_after: Optional[str] = None
    version_before: Optional[int] = None
    version_after: Optional[int] = None
    executed_at: datetime
    details: str


class EvidenceSignatureApprovalResponse(BaseModel):
    approval_id: str
    signer_id: str
    signer_role: str
    signature_valid: bool
    signed_at: datetime


class EvidenceSignatureVerificationResponse(BaseModel):
    evidence_id: UUID
    signature_present: bool
    signature_valid: bool
    signature_key_id: Optional[str] = None
    signed_at: Optional[datetime] = None
    sealed: bool
    sealed_at: Optional[datetime] = None
    sealed_by: Optional[UUID] = None
    required_signatures: int
    total_signatures: int
    total_valid_signatures: int
    approvals: List[EvidenceSignatureApprovalResponse] = []
    verified_at: datetime
    verification_reason: Optional[str] = None


class EvidenceSealResponse(BaseModel):
    evidence_id: UUID
    status: str
    sealed: bool
    sealed_at: datetime
    sealed_by: UUID
    signature_key_id: str
    signature_valid: bool
    integrity_status: str
    required_signatures: int
    total_valid_signatures: int
    approvals: List[EvidenceSignatureApprovalResponse] = []
    message: str


class IntegrityVerificationProfile(BaseModel):
    name: str
    description: str
    max_items: int
    evidence_classes: List[str]


class IntegrityProfilesResponse(BaseModel):
    profiles: List[IntegrityVerificationProfile]


class BulkIntegrityVerifyRequest(BaseModel):
    profile: Literal["STANDARD", "CASE_TRIAGE", "FORENSIC_STRICT"] = "STANDARD"
    case_id: Optional[UUID] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    max_items: Optional[int] = Field(default=None, ge=1, le=5000)


class BulkIntegrityVerificationItem(BaseModel):
    evidence_id: str
    integrity_status: str
    original_hash: Optional[str]
    computed_hash: Optional[str]
    verification_timestamp: datetime
    file_size: Optional[int]
    evidence_class: str
    primary_algorithm: Optional[str] = None
    secondary_algorithm: Optional[str] = None
    secondary_original_hash: Optional[str] = None
    secondary_computed_hash: Optional[str] = None
    secondary_status: Optional[str] = None
    dual_hash_enabled: bool = False
    error: Optional[str] = None


class BulkIntegrityVerifyResponse(BaseModel):
    profile: str
    case_id: Optional[UUID] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    total_selected: int
    total_verified: int
    status_counts: dict
    results: List[BulkIntegrityVerificationItem]


class IntegrityTrendPoint(BaseModel):
    day: str
    total: int
    valid: int
    compromised: int
    file_missing: int
    decryption_failed: int
    unknown: int


class IntegrityTrendResponse(BaseModel):
    days: int
    case_id: Optional[UUID] = None
    points: List[IntegrityTrendPoint]
    summary: dict


class IntegrityMonitorPolicy(BaseModel):
    profile: str
    interval_minutes: int
    max_items: int
    retry_attempts: int
    escalation_threshold: int
    description: str


class IntegrityMonitorRuntimeResponse(BaseModel):
    enabled: bool
    running: bool
    last_error: Optional[str] = None
    last_run_by_profile: dict
    policies: dict


class IntegrityMonitorRunResponse(BaseModel):
    run_id: str
    profile: str
    status: str
    total_selected: int
    total_checked: int
    valid_count: int
    compromised_count: int
    file_missing_count: int
    decryption_failed_count: int
    unknown_count: int
    retry_count: int
    started_at: datetime
    completed_at: Optional[datetime] = None
    duration_ms: Optional[int] = None
    error_details: Optional[str] = None


class IntegrityMonitorRunHistoryResponse(BaseModel):
    days: int
    profile: Optional[str] = None
    runs: List[IntegrityMonitorRunResponse]


class IntegrityDriftPoint(BaseModel):
    day: str
    runs: int
    checked: int
    valid: int
    drift_failures: int
    drift_rate: float
    run_success_rate: float


class IntegrityDriftTrendResponse(BaseModel):
    days: int
    profile: Optional[str] = None
    points: List[IntegrityDriftPoint]
    summary: dict
