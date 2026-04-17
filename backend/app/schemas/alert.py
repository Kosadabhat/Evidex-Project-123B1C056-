"""Pydantic schemas for security alerts"""
from pydantic import BaseModel, Field
from datetime import datetime
from uuid import UUID
from typing import Dict, List, Optional


class SecurityAlertIncidentLinkResponse(BaseModel):
    id: UUID
    alert_id: UUID
    incident_reference: str
    incident_status: str
    linked_by: UUID
    linked_at: datetime
    notes: Optional[str]
    updated_at: datetime

    class Config:
        from_attributes = True

class SecurityAlertResponse(BaseModel):
    """Response schema for security alert"""
    id: UUID
    user_id: Optional[UUID]
    alert_type: str
    severity: str
    description: str
    created_at: datetime
    resolved: bool
    resolved_at: Optional[datetime]
    incident_link: Optional[SecurityAlertIncidentLinkResponse] = None
    
    class Config:
        from_attributes = True

class AlertResolveRequest(BaseModel):
    """Schema for resolving an alert"""
    notes: Optional[str] = None


class AlertIncidentLinkRequest(BaseModel):
    """Schema for linking alert to incident workflow."""
    incident_reference: str = Field(..., min_length=3, max_length=120)
    incident_status: str = Field(default="OPEN", min_length=2, max_length=40)
    notes: Optional[str] = Field(default=None, max_length=1000)


class AlertRuleCreateRequest(BaseModel):
    """Schema for creating a custom alert rule."""
    name: str = Field(..., min_length=3, max_length=120)
    description: Optional[str] = Field(default=None, max_length=1000)
    alert_type: Optional[str] = Field(default=None, max_length=100)
    severity: Optional[str] = Field(default=None, max_length=20)
    keyword: Optional[str] = Field(default=None, max_length=160)
    min_occurrences: int = Field(default=1, ge=1, le=1000)
    window_minutes: int = Field(default=60, ge=1, le=1440)
    escalate_severity: str = Field(default="HIGH", min_length=3, max_length=20)
    enabled: bool = True


class AlertRuleUpdateRequest(BaseModel):
    """Schema for patching a custom alert rule."""
    description: Optional[str] = Field(default=None, max_length=1000)
    alert_type: Optional[str] = Field(default=None, max_length=100)
    severity: Optional[str] = Field(default=None, max_length=20)
    keyword: Optional[str] = Field(default=None, max_length=160)
    min_occurrences: Optional[int] = Field(default=None, ge=1, le=1000)
    window_minutes: Optional[int] = Field(default=None, ge=1, le=1440)
    escalate_severity: Optional[str] = Field(default=None, min_length=3, max_length=20)
    enabled: Optional[bool] = None


class AlertRuleResponse(BaseModel):
    id: UUID
    name: str
    description: Optional[str]
    alert_type: Optional[str]
    severity: Optional[str]
    keyword: Optional[str]
    min_occurrences: int
    window_minutes: int
    escalate_severity: str
    enabled: bool
    created_by: UUID
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class AlertAnalyticsPoint(BaseModel):
    day: str
    created: int
    resolved: int


class AlertAnalyticsResponse(BaseModel):
    days: int
    total_alerts: int
    open_alerts: int
    resolved_alerts: int
    avg_resolution_hours: Optional[float] = None
    by_severity: Dict[str, int]
    by_type: Dict[str, int]
    top_types: List[str]
    timeline: List[AlertAnalyticsPoint]
