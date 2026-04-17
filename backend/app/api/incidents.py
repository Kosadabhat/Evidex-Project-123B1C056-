"""Incident response management API endpoints."""

from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.security import CurrentUser, get_current_user, get_db, require_admin
from app.schemas.incident import (
    IncidentAssignmentRequest,
    IncidentAssignmentResponse,
    IncidentBundleResponse,
    IncidentCreateRequest,
    IncidentDetailResponse,
    IncidentEventCreateRequest,
    IncidentEventResponse,
    IncidentResponse,
    IncidentStatusUpdateRequest,
)
from app.services.audit import get_client_ip, get_user_agent, log_audit_event
from app.services.incidents import (
    add_incident_event,
    assign_incident,
    create_incident,
    create_incident_from_alert,
    generate_incident_bundle,
    get_incident_or_404,
    list_incidents,
    update_incident_status,
)
from app.db.models import IncidentAssignment, IncidentEvent, SecurityAlert

router = APIRouter()


def _can_view_incidents(current_user: CurrentUser) -> bool:
    return current_user.role in ["admin", "auditor", "compliance_officer"]


@router.get("", response_model=List[IncidentResponse], status_code=status.HTTP_200_OK)
async def list_incidents_endpoint(
    status_filter: Optional[str] = None,
    severity_filter: Optional[str] = None,
    assigned_to: Optional[UUID] = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """List incidents for incident response operations."""

    if not _can_view_incidents(current_user):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions to view incidents")

    incidents = list_incidents(
        db,
        status_filter=status_filter,
        severity_filter=severity_filter,
        assigned_to=assigned_to,
    )
    return incidents


@router.post("", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
async def create_incident_endpoint(
    payload: IncidentCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Create incident manually for non-automated response workflows."""

    incident = create_incident(
        db,
        title=payload.title,
        description=payload.description,
        severity=payload.severity,
        created_by=current_user.id,
        source_alert_id=payload.source_alert_id,
        auto_generated=False,
    )

    log_audit_event(
        db=db,
        action="INCIDENT_CREATED",
        user_id=current_user.id,
        resource_type="INCIDENT",
        resource_id=str(incident.id),
        details=f"ref={incident.incident_reference}; severity={incident.severity}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return incident


@router.post("/from-alert/{alert_id}", response_model=IncidentResponse, status_code=status.HTTP_200_OK)
async def create_incident_from_alert_endpoint(
    alert_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Create or return linked incident from an alert."""

    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    incident = create_incident_from_alert(db, alert, actor_id=current_user.id)

    log_audit_event(
        db=db,
        action="INCIDENT_CREATED_FROM_ALERT",
        user_id=current_user.id,
        resource_type="INCIDENT",
        resource_id=str(incident.id),
        details=f"source_alert_id={alert.id}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return incident


@router.get("/{incident_id}", response_model=IncidentDetailResponse, status_code=status.HTTP_200_OK)
async def get_incident_details_endpoint(
    incident_id: UUID,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Get incident with signed timeline and assignment history."""

    if not _can_view_incidents(current_user):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions to view incidents")

    incident = get_incident_or_404(db, incident_id)
    events = db.query(IncidentEvent).filter(IncidentEvent.incident_id == incident.id).order_by(IncidentEvent.created_at.asc()).all()
    assignments = db.query(IncidentAssignment).filter(IncidentAssignment.incident_id == incident.id).order_by(IncidentAssignment.assigned_at.asc()).all()

    return IncidentDetailResponse(
        incident=incident,
        events=events,
        assignments=assignments,
    )


@router.patch("/{incident_id}/status", response_model=IncidentResponse, status_code=status.HTTP_200_OK)
async def update_incident_status_endpoint(
    incident_id: UUID,
    payload: IncidentStatusUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Update incident status for triage/containment/closure lifecycle."""

    incident = get_incident_or_404(db, incident_id)
    updated_incident = update_incident_status(
        db,
        incident=incident,
        status_value=payload.status,
        actor_id=current_user.id,
        note=payload.note,
    )

    log_audit_event(
        db=db,
        action="INCIDENT_STATUS_UPDATED",
        user_id=current_user.id,
        resource_type="INCIDENT",
        resource_id=str(updated_incident.id),
        details=f"status={updated_incident.status}; note={payload.note or ''}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return updated_incident


@router.post("/{incident_id}/assign", response_model=IncidentAssignmentResponse, status_code=status.HTTP_200_OK)
async def assign_incident_endpoint(
    incident_id: UUID,
    payload: IncidentAssignmentRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Assign incident ownership to responder."""

    incident = get_incident_or_404(db, incident_id)
    assignment = assign_incident(
        db,
        incident=incident,
        assigned_to=payload.assigned_to,
        assigned_by=current_user.id,
        note=payload.note,
    )

    log_audit_event(
        db=db,
        action="INCIDENT_ASSIGNED",
        user_id=current_user.id,
        resource_type="INCIDENT",
        resource_id=str(incident_id),
        details=f"assigned_to={payload.assigned_to}; note={payload.note or ''}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return assignment


@router.post("/{incident_id}/events", response_model=IncidentEventResponse, status_code=status.HTTP_201_CREATED)
async def add_incident_event_endpoint(
    incident_id: UUID,
    payload: IncidentEventCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Add signed incident response timeline note/event."""

    incident = get_incident_or_404(db, incident_id)
    event = add_incident_event(
        db,
        incident=incident,
        actor_id=current_user.id,
        event_type=payload.event_type,
        notes=payload.notes,
    )

    log_audit_event(
        db=db,
        action="INCIDENT_EVENT_ADDED",
        user_id=current_user.id,
        resource_type="INCIDENT",
        resource_id=str(incident_id),
        details=f"event_type={payload.event_type}; notes={payload.notes or ''}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return event


@router.get("/{incident_id}/bundle", response_model=IncidentBundleResponse, status_code=status.HTTP_200_OK)
async def export_incident_bundle_endpoint(
    incident_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Export incident evidence bundle with linked alerts/cases/evidence references."""

    if not _can_view_incidents(current_user):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions to export incident bundle")

    incident = get_incident_or_404(db, incident_id)
    bundle = generate_incident_bundle(db, incident)

    log_audit_event(
        db=db,
        action="INCIDENT_BUNDLE_EXPORTED",
        user_id=current_user.id,
        resource_type="INCIDENT",
        resource_id=str(incident_id),
        details=f"linked_alerts={len(bundle['linked_alert_ids'])}; evidence_refs={len(bundle['related_evidence_ids'])}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return IncidentBundleResponse(**bundle)
