"""Pydantic schemas for compliance mapping and posture reporting."""

from datetime import datetime
from typing import List, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ComplianceControlCreateRequest(BaseModel):
    standard: str = Field(..., min_length=2, max_length=80)
    control_id: str = Field(..., min_length=3, max_length=120)
    title: str = Field(..., min_length=3, max_length=255)
    description: Optional[str] = Field(default=None, max_length=3000)
    owner_role: str = Field(default="compliance_officer", min_length=2, max_length=50)
    status: str = Field(default="PARTIAL", min_length=4, max_length=30)
    evidence_required: bool = True


class ComplianceControlStatusUpdateRequest(BaseModel):
    status: str = Field(..., min_length=4, max_length=30)
    description: Optional[str] = Field(default=None, max_length=3000)


class ComplianceControlResponse(BaseModel):
    id: UUID
    standard: str
    control_id: str
    title: str
    description: Optional[str] = None
    owner_role: str
    status: str
    evidence_required: bool
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ComplianceMappingCreateRequest(BaseModel):
    control_uuid: UUID
    evidence_id: Optional[UUID] = None
    case_id: Optional[UUID] = None
    report_type: Optional[str] = Field(default=None, max_length=80)
    report_reference: Optional[str] = Field(default=None, max_length=255)
    mapping_status: str = Field(default="LINKED", min_length=4, max_length=30)
    notes: Optional[str] = Field(default=None, max_length=3000)


class ComplianceMappingResponse(BaseModel):
    id: UUID
    control_uuid: UUID
    evidence_id: Optional[UUID] = None
    case_id: Optional[UUID] = None
    report_type: Optional[str] = None
    report_reference: Optional[str] = None
    mapping_status: str
    mapped_by: UUID
    notes: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ComplianceGapItem(BaseModel):
    control_uuid: UUID
    control_id: str
    standard: str
    title: str
    status: str
    mapping_count: int


class CompliancePostureResponse(BaseModel):
    generated_at: datetime
    standard_filter: Optional[str] = None
    total_controls: int
    implemented_controls: int
    partial_controls: int
    not_implemented_controls: int
    total_mappings: int
    coverage_percentage: float
    open_gaps: List[ComplianceGapItem]


class ComplianceAuditPackageResponse(BaseModel):
    generated_at: datetime
    standard_filter: Optional[str] = None
    controls_in_scope: int
    mappings_in_scope: int
    linked_evidence_count: int
    linked_case_count: int
    open_gap_count: int
    recent_report_events: List[dict]
    controls: List[ComplianceControlResponse]
    posture: CompliancePostureResponse
