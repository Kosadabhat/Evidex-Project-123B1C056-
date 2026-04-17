"""Pydantic schemas for audit logs"""
from pydantic import BaseModel, ConfigDict
from datetime import datetime
from uuid import UUID
from typing import Optional, List

class AuditLogResponse(BaseModel):
    """Response model for audit log entry"""
    id: UUID
    user_id: Optional[UUID]
    action: str
    resource_type: Optional[str]
    resource_id: Optional[str]
    details: Optional[str]
    ip_address: Optional[str]
    user_agent: Optional[str]
    timestamp: datetime
    prev_hash: Optional[str]
    curr_hash: str

    model_config = ConfigDict(from_attributes=True)


class AuditChainFailure(BaseModel):
    log_id: str
    timestamp: datetime
    reason: str


class AuditChainVerificationResponse(BaseModel):
    valid: bool
    checked_count: int
    started_at: Optional[datetime] = None
    ended_at: Optional[datetime] = None
    first_failure: Optional[AuditChainFailure] = None
    verified_at: datetime


class AuditPolicyResponse(BaseModel):
    retention_days: int
    export_max_records: int
    worm_append_only: bool


class AuditExportResponse(BaseModel):
    format: str
    generated_at: datetime
    retention_days: int
    max_export_records: int
    exported_count: int
    records: List[AuditLogResponse]
    csv_data: Optional[str] = None
