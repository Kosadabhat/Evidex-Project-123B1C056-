"""Chain of custody schemas"""
from pydantic import BaseModel, Field, ConfigDict
from datetime import datetime
from uuid import UUID
from typing import List, Optional, Literal

class CustodyLogResponse(BaseModel):
    """Response schema for custody log entry"""
    id: UUID
    evidence_id: UUID
    action: str
    performed_by: UUID
    timestamp: datetime
    curr_hash: str
    signature: Optional[str] = None
    signature_key_id: Optional[str] = None
    
    model_config = ConfigDict(from_attributes=True)

class CustodyTimelineResponse(BaseModel):
    """Response schema for custody timeline"""
    evidence_id: UUID
    chain_valid: bool
    custody_events: List[CustodyLogResponse]
    
    model_config = ConfigDict(from_attributes=True)


class CustodyTransferRequest(BaseModel):
    requested_to: UUID
    reason: Optional[str] = Field(default=None, max_length=500)


class CustodyTransferDecisionRequest(BaseModel):
    decision: Literal["ACCEPT", "REJECT"]
    response_notes: Optional[str] = Field(default=None, max_length=500)


class CustodyTransferResponse(BaseModel):
    id: UUID
    evidence_id: UUID
    requested_by: UUID
    requested_to: UUID
    status: str
    reason: Optional[str] = None
    requested_at: datetime
    responded_at: Optional[datetime] = None
    responded_by: Optional[UUID] = None
    response_notes: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)
