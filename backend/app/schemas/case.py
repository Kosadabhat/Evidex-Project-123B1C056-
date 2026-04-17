"""Pydantic schemas for case management"""
from pydantic import BaseModel, ConfigDict, Field
from datetime import datetime
from uuid import UUID
from typing import Optional, List, Literal

class CaseCreate(BaseModel):
    """Schema for creating a new case"""
    title: str
    description: Optional[str] = None
    
class CaseResponse(BaseModel):
    """Response schema for case"""
    id: UUID
    title: str
    description: Optional[str]
    status: str
    created_by: UUID
    created_at: datetime
    
    model_config = ConfigDict(from_attributes=True)

class CaseAssignRequest(BaseModel):
    """Schema for assigning investigator to case"""
    investigator_id: UUID

class CaseAssignmentResponse(BaseModel):
    """Response schema for case assignment"""
    id: UUID
    case_id: UUID
    investigator_id: UUID
    assigned_at: datetime
    
    model_config = ConfigDict(from_attributes=True)

class CaseEvidenceResponse(BaseModel):
    """Response schema for case evidence link"""
    id: UUID
    case_id: UUID
    evidence_id: UUID
    linked_at: datetime
    linked_by: UUID
    
    model_config = ConfigDict(from_attributes=True)

class CaseDetailResponse(BaseModel):
    """Detailed case information with linked evidence"""
    id: UUID
    title: str
    description: Optional[str]
    status: str
    created_by: UUID
    created_at: datetime
    assigned_investigators: List[UUID]
    linked_evidence_ids: List[UUID]
    
    model_config = ConfigDict(from_attributes=True)


class CaseStatusUpdateResponse(BaseModel):
    id: UUID
    status: str
    updated_at: datetime
    message: str


class CaseNoteCreateRequest(BaseModel):
    note: str = Field(..., min_length=3, max_length=4000)
    note_type: Literal["GENERAL", "FINDING", "ACTION", "LEGAL"] = "GENERAL"


class CaseNoteResponse(BaseModel):
    id: UUID
    case_id: UUID
    author_id: UUID
    note: str
    note_type: str
    signature: str
    signature_key_id: str
    signature_valid: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class CaseCommentCreateRequest(BaseModel):
    comment: str = Field(..., min_length=2, max_length=2000)


class CaseCommentResponse(BaseModel):
    id: UUID
    case_id: UUID
    author_id: UUID
    comment: str
    signature: str
    signature_key_id: str
    signature_valid: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class CaseTaskCreateRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    description: Optional[str] = Field(default=None, max_length=3000)
    assigned_to: Optional[UUID] = None
    due_at: Optional[datetime] = None


class CaseTaskUpdateRequest(BaseModel):
    status: Literal["OPEN", "IN_PROGRESS", "BLOCKED", "DONE"]
    note: Optional[str] = Field(default=None, max_length=1000)


class CaseTaskResponse(BaseModel):
    id: UUID
    case_id: UUID
    created_by: UUID
    assigned_to: Optional[UUID] = None
    title: str
    description: Optional[str] = None
    status: str
    due_at: Optional[datetime] = None
    created_at: datetime
    completed_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class CaseTimelineEntryResponse(BaseModel):
    event_type: str
    timestamp: datetime
    actor_id: Optional[UUID] = None
    reference_id: Optional[str] = None
    details: Optional[str] = None


class CaseTimelineResponse(BaseModel):
    case_id: UUID
    total_events: int
    events: List[CaseTimelineEntryResponse]
