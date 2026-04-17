"""Incident response service helpers."""

from __future__ import annotations

import re
from datetime import datetime
from typing import List, Optional
from uuid import UUID, uuid4

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.db.models import (
    Case,
    Incident,
    IncidentAssignment,
    IncidentEvent,
    Evidence,
    SecurityAlert,
    SecurityAlertIncidentLink,
    User,
)
from app.services.audit import log_audit_event
from app.services.custody_signing import get_signing_key_id, sign_payload


INCIDENT_STATUSES = {"OPEN", "TRIAGED", "INVESTIGATING", "CONTAINED", "CLOSED"}
INCIDENT_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
UUID_PATTERN = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}"
)


def _normalize_incident_status(status_value: str) -> str:
    status_normalized = status_value.strip().upper()
    if status_normalized not in INCIDENT_STATUSES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid incident status")
    return status_normalized


def _normalize_incident_severity(severity_value: str) -> str:
    severity_normalized = severity_value.strip().upper()
    if severity_normalized not in INCIDENT_SEVERITIES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid incident severity")
    return severity_normalized


def _generate_incident_reference() -> str:
    return f"INC-{datetime.utcnow().strftime('%Y%m%d')}-{str(uuid4())[:8].upper()}"


def _create_event(
    db: Session,
    incident_id: UUID,
    event_type: str,
    actor_id: Optional[UUID],
    notes: Optional[str],
) -> IncidentEvent:
    payload = {
        "incident_id": str(incident_id),
        "event_type": event_type,
        "actor_id": str(actor_id) if actor_id else None,
        "notes": notes,
        "created_at": datetime.utcnow().isoformat(),
    }

    event = IncidentEvent(
        incident_id=incident_id,
        event_type=event_type,
        actor_id=actor_id,
        notes=notes,
        signature=sign_payload(payload),
        signature_key_id=get_signing_key_id(),
        created_at=datetime.utcnow(),
    )
    db.add(event)
    return event


def create_incident(
    db: Session,
    *,
    title: str,
    description: str,
    severity: str,
    created_by: Optional[UUID],
    source_alert_id: Optional[UUID] = None,
    auto_generated: bool = False,
) -> Incident:
    linked_by = created_by
    if source_alert_id and linked_by is None:
        source_alert = db.query(SecurityAlert).filter(SecurityAlert.id == source_alert_id).first()
        linked_by = source_alert.user_id if source_alert else None

    incident = Incident(
        incident_reference=_generate_incident_reference(),
        title=title.strip(),
        description=description.strip(),
        severity=_normalize_incident_severity(severity),
        status="OPEN",
        source_alert_id=source_alert_id,
        created_by=created_by,
        auto_generated=auto_generated,
        created_at=datetime.utcnow(),
        updated_at=datetime.utcnow(),
    )
    db.add(incident)
    db.flush()

    _create_event(
        db,
        incident_id=incident.id,
        event_type="CREATED",
        actor_id=created_by,
        notes="Auto-generated from alert" if auto_generated else "Incident created manually",
    )

    if source_alert_id:
        existing_link = db.query(SecurityAlertIncidentLink).filter(
            SecurityAlertIncidentLink.alert_id == source_alert_id
        ).first()
        if not existing_link and linked_by is not None:
            db.add(
                SecurityAlertIncidentLink(
                    alert_id=source_alert_id,
                    incident_reference=incident.incident_reference,
                    incident_status=incident.status,
                    linked_by=linked_by,
                    linked_at=datetime.utcnow(),
                    notes="Auto-link from incident creation",
                    updated_at=datetime.utcnow(),
                )
            )

    db.commit()
    db.refresh(incident)
    return incident


def create_incident_from_alert(db: Session, alert: SecurityAlert, actor_id: Optional[UUID] = None) -> Incident:
    existing_link = db.query(SecurityAlertIncidentLink).filter(
        SecurityAlertIncidentLink.alert_id == alert.id
    ).first()
    if existing_link:
        existing_incident = db.query(Incident).filter(
            Incident.incident_reference == existing_link.incident_reference
        ).first()
        if existing_incident:
            return existing_incident

    incident = create_incident(
        db,
        title=f"Security Incident: {alert.alert_type}",
        description=alert.description,
        severity=alert.severity,
        created_by=actor_id,
        source_alert_id=alert.id,
        auto_generated=True,
    )

    log_audit_event(
        db=db,
        action="INCIDENT_AUTO_CREATED",
        user_id=actor_id,
        resource_type="INCIDENT",
        resource_id=str(incident.id),
        details=f"source_alert_id={alert.id}; severity={alert.severity}",
    )

    return incident


def list_incidents(
    db: Session,
    *,
    status_filter: Optional[str] = None,
    severity_filter: Optional[str] = None,
    assigned_to: Optional[UUID] = None,
) -> List[Incident]:
    query = db.query(Incident)

    if status_filter:
        query = query.filter(Incident.status == _normalize_incident_status(status_filter))
    if severity_filter:
        query = query.filter(Incident.severity == _normalize_incident_severity(severity_filter))
    if assigned_to:
        query = query.filter(Incident.assigned_to == assigned_to)

    return query.order_by(Incident.created_at.desc()).all()


def get_incident_or_404(db: Session, incident_id: UUID) -> Incident:
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return incident


def add_incident_event(
    db: Session,
    *,
    incident: Incident,
    actor_id: Optional[UUID],
    event_type: str,
    notes: Optional[str],
) -> IncidentEvent:
    event = _create_event(
        db,
        incident_id=incident.id,
        event_type=event_type.strip().upper(),
        actor_id=actor_id,
        notes=notes,
    )
    incident.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(event)
    return event


def assign_incident(
    db: Session,
    *,
    incident: Incident,
    assigned_to: UUID,
    assigned_by: UUID,
    note: Optional[str] = None,
) -> IncidentAssignment:
    target_user = db.query(User).filter(User.id == assigned_to, User.is_active == True).first()
    if not target_user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assigned user not found or inactive")

    assignment = IncidentAssignment(
        incident_id=incident.id,
        assigned_to=assigned_to,
        assigned_by=assigned_by,
        assigned_at=datetime.utcnow(),
        notes=note,
    )
    db.add(assignment)
    incident.assigned_to = assigned_to
    incident.updated_at = datetime.utcnow()

    _create_event(
        db,
        incident_id=incident.id,
        event_type="ASSIGNED",
        actor_id=assigned_by,
        notes=f"Assigned to user={assigned_to}; note={note or ''}",
    )

    db.commit()
    db.refresh(assignment)
    return assignment


def update_incident_status(
    db: Session,
    *,
    incident: Incident,
    status_value: str,
    actor_id: UUID,
    note: Optional[str] = None,
) -> Incident:
    previous_status = incident.status
    incident.status = _normalize_incident_status(status_value)
    incident.updated_at = datetime.utcnow()

    if incident.status == "CLOSED":
        incident.closed_at = datetime.utcnow()
        incident.closed_by = actor_id
    else:
        incident.closed_at = None
        incident.closed_by = None

    _create_event(
        db,
        incident_id=incident.id,
        event_type="STATUS_UPDATED",
        actor_id=actor_id,
        notes=f"{previous_status} -> {incident.status}; note={note or ''}",
    )

    linked = db.query(SecurityAlertIncidentLink).filter(
        SecurityAlertIncidentLink.incident_reference == incident.incident_reference
    ).all()
    for link in linked:
        link.incident_status = incident.status
        link.updated_at = datetime.utcnow()

    db.commit()
    db.refresh(incident)
    return incident


def _extract_candidate_uuids(text: str) -> List[UUID]:
    values: List[UUID] = []
    for match in UUID_PATTERN.findall(text or ""):
        try:
            values.append(UUID(match))
        except ValueError:
            continue
    # Preserve order while removing duplicates.
    seen = set()
    deduped: List[UUID] = []
    for item in values:
        if item in seen:
            continue
        seen.add(item)
        deduped.append(item)
    return deduped


def generate_incident_bundle(db: Session, incident: Incident) -> dict:
    links = db.query(SecurityAlertIncidentLink).filter(
        SecurityAlertIncidentLink.incident_reference == incident.incident_reference
    ).all()

    linked_alert_ids = [link.alert_id for link in links]
    linked_alerts = []
    if linked_alert_ids:
        linked_alerts = db.query(SecurityAlert).filter(SecurityAlert.id.in_(linked_alert_ids)).all()

    related_ids: List[UUID] = []
    for linked_alert in linked_alerts:
        related_ids.extend(_extract_candidate_uuids(linked_alert.description))

    related_evidence_ids = [
        evidence.id for evidence in db.query(Evidence).filter(Evidence.id.in_(related_ids)).all()
    ]
    related_case_ids = [
        case.id for case in db.query(Case).filter(Case.id.in_(related_ids)).all()
    ]

    timeline = db.query(IncidentEvent).filter(
        IncidentEvent.incident_id == incident.id
    ).order_by(IncidentEvent.created_at.asc()).all()

    return {
        "incident": incident,
        "linked_alert_ids": linked_alert_ids,
        "related_evidence_ids": related_evidence_ids,
        "related_case_ids": related_case_ids,
        "timeline": timeline,
        "generated_at": datetime.utcnow(),
    }
