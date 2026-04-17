"""Pydantic schemas for evidence lifecycle management."""

from datetime import datetime
from typing import List, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class LifecycleStatusResponse(BaseModel):
    """Response after lifecycle status transition."""

    evidence_id: UUID
    status: str
    status_updated_at: datetime
    message: str
    retention_until: Optional[datetime] = None
    approvals_required: Optional[int] = None
    approvals_collected: Optional[int] = None


class DeleteConfirmRequest(BaseModel):
    """Request payload to confirm irreversible evidence deletion."""

    confirm: bool
    reason: Optional[str] = Field(default=None, max_length=500)


class DeletionApprovalRequest(BaseModel):
    """Admin approval payload for multi-step deletion workflow."""

    reason: Optional[str] = Field(default=None, max_length=500)


class DeletionApprovalResponse(BaseModel):
    id: UUID
    evidence_id: UUID
    approved_by: UUID
    approved_at: datetime
    reason: Optional[str] = None
    approvals_required: int
    approvals_collected: int

    model_config = ConfigDict(from_attributes=True)


class DeletionApprovalStatusResponse(BaseModel):
    evidence_id: UUID
    status: str
    approvals_required: int
    approvals_collected: int
    approved_by_ids: List[UUID]
    last_approved_at: Optional[datetime] = None
    deletion_ready: bool


class KeyDestructionProofResponse(BaseModel):
    evidence_id: UUID
    destroyed_by: UUID
    destroyed_at: datetime
    proof_hash: str
    wrapping_key_id: Optional[str] = None
    key_version: Optional[int] = None
    details: Optional[str] = None


class RetentionEnforcementResponse(BaseModel):
    run_id: UUID
    dry_run: bool
    total_due: int
    archived_count: int
    skipped_count: int
    due_evidence_ids: List[UUID]
    archived_evidence_ids: List[UUID]
    executed_at: datetime


class DeletionCertificate(BaseModel):
    """Legal certificate proving secure, policy-compliant evidence destruction."""

    certificate_generated_at: datetime
    compliance_standards: List[str] = []
    evidence_id: UUID
    filename: str
    original_sha256_hash: str
    deletion_timestamp: datetime
    deleted_by: Optional[UUID] = None
    deleter_role: Optional[str] = None
    deletion_reason: Optional[str] = None
    legal_hold_compliant: Optional[bool] = None
    statement: str
