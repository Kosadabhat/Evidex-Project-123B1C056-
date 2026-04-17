"""Pydantic schemas for incident response management."""

from datetime import datetime
from typing import List, Optional
from uuid import UUID

from pydantic import BaseModel, Field


class IncidentCreateRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=255)
    description: str = Field(..., min_length=5, max_length=5000)
    severity: str = Field(..., min_length=3, max_length=20)
    source_alert_id: Optional[UUID] = None


class IncidentStatusUpdateRequest(BaseModel):
    status: str = Field(..., min_length=3, max_length=40)
    note: Optional[str] = Field(default=None, max_length=2000)


class IncidentAssignmentRequest(BaseModel):
    assigned_to: UUID
    note: Optional[str] = Field(default=None, max_length=2000)


class IncidentEventCreateRequest(BaseModel):
    event_type: str = Field(default="NOTE", min_length=2, max_length=60)
    notes: Optional[str] = Field(default=None, max_length=5000)


class IncidentEventResponse(BaseModel):
    id: UUID
    incident_id: UUID
    event_type: str
    actor_id: Optional[UUID] = None
    notes: Optional[str] = None
    signature: str
    signature_key_id: str
    created_at: datetime

    class Config:
        from_attributes = True


class IncidentAssignmentResponse(BaseModel):
    id: UUID
    incident_id: UUID
    assigned_to: UUID
    assigned_by: UUID
    assigned_at: datetime
    notes: Optional[str] = None

    class Config:
        from_attributes = True


class IncidentResponse(BaseModel):
    id: UUID
    incident_reference: str
    title: str
    description: str
    severity: str
    status: str
    source_alert_id: Optional[UUID] = None
    created_by: Optional[UUID] = None
    assigned_to: Optional[UUID] = None
    auto_generated: bool
    created_at: datetime
    updated_at: datetime
    closed_at: Optional[datetime] = None
    closed_by: Optional[UUID] = None

    class Config:
        from_attributes = True


class IncidentDetailResponse(BaseModel):
    incident: IncidentResponse
    events: List[IncidentEventResponse]
    assignments: List[IncidentAssignmentResponse]


class IncidentBundleResponse(BaseModel):
    incident: IncidentResponse
    linked_alert_ids: List[UUID]
    related_evidence_ids: List[UUID]
    related_case_ids: List[UUID]
    timeline: List[IncidentEventResponse]
    generated_at: datetime
