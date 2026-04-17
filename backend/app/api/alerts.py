"""Security alert management API endpoints"""
from fastapi import APIRouter, Depends, HTTPException, status, Query, Request
from sqlalchemy.orm import Session
from typing import Dict, List, Optional
from uuid import UUID
from datetime import datetime, timedelta
from app.db.models import SecurityAlert, SecurityAlertIncidentLink, SecurityAlertRule
from app.schemas.alert import (
    AlertAnalyticsPoint,
    AlertAnalyticsResponse,
    AlertIncidentLinkRequest,
    AlertResolveRequest,
    AlertRuleCreateRequest,
    AlertRuleResponse,
    AlertRuleUpdateRequest,
    SecurityAlertIncidentLinkResponse,
    SecurityAlertResponse,
)
from app.core.security import get_db, require_admin, CurrentUser
from app.services.audit import log_audit_event, get_client_ip, get_user_agent

router = APIRouter()


def _serialize_alert(
    alert: SecurityAlert,
    incident_link: Optional[SecurityAlertIncidentLink] = None,
) -> SecurityAlertResponse:
    link_payload = None
    if incident_link:
        link_payload = SecurityAlertIncidentLinkResponse(
            id=incident_link.id,
            alert_id=incident_link.alert_id,
            incident_reference=incident_link.incident_reference,
            incident_status=incident_link.incident_status,
            linked_by=incident_link.linked_by,
            linked_at=incident_link.linked_at,
            notes=incident_link.notes,
            updated_at=incident_link.updated_at,
        )

    return SecurityAlertResponse(
        id=alert.id,
        user_id=alert.user_id,
        alert_type=alert.alert_type,
        severity=alert.severity,
        description=alert.description,
        created_at=alert.created_at,
        resolved=alert.resolved,
        resolved_at=alert.resolved_at,
        incident_link=link_payload,
    )


def _links_by_alert_id(db: Session, alert_ids: List[UUID]) -> Dict[UUID, SecurityAlertIncidentLink]:
    if not alert_ids:
        return {}

    links = db.query(SecurityAlertIncidentLink).filter(
        SecurityAlertIncidentLink.alert_id.in_(alert_ids)
    ).all()
    return {link.alert_id: link for link in links}

@router.get("", response_model=List[SecurityAlertResponse], status_code=status.HTTP_200_OK)
async def list_alerts(
    severity: Optional[str] = Query(None, description="Filter by severity: LOW, MEDIUM, HIGH, CRITICAL"),
    alert_type: Optional[str] = Query(None, description="Filter by alert type"),
    resolved: Optional[bool] = Query(None, description="Filter by resolution status"),
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    List security alerts - ADMIN ONLY
    
    Returns list of security alerts with optional filtering.
    Only administrators can view security alerts.
    
    Query Parameters:
    - severity: Filter by severity level
    - alert_type: Filter by alert type
    - resolved: Filter by resolution status (true/false)
    
    Security:
    - Admin role required
    - Read-only operation (no audit log needed)
    """
    
    # Build query
    query = db.query(SecurityAlert)
    
    # Apply filters
    if severity:
        query = query.filter(SecurityAlert.severity == severity.upper())
    
    if alert_type:
        query = query.filter(SecurityAlert.alert_type == alert_type.upper())
    
    if resolved is not None:
        query = query.filter(SecurityAlert.resolved == resolved)
    
    # Order by created_at descending (newest first)
    alerts = query.order_by(SecurityAlert.created_at.desc()).all()
    alert_ids = [alert.id for alert in alerts]
    links = _links_by_alert_id(db, alert_ids)

    return [_serialize_alert(alert, links.get(alert.id)) for alert in alerts]


@router.get("/analytics", response_model=AlertAnalyticsResponse, status_code=status.HTTP_200_OK)
async def get_alert_analytics(
    days: int = Query(30, ge=1, le=365),
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """Alert analytics for admin dashboard beyond list/filter views."""

    since = datetime.utcnow() - timedelta(days=days)
    alerts = db.query(SecurityAlert).filter(SecurityAlert.created_at >= since).all()

    total_alerts = len(alerts)
    open_alerts = len([alert for alert in alerts if not alert.resolved])
    resolved_alerts = total_alerts - open_alerts

    by_severity = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    by_type: Dict[str, int] = {}

    resolution_hours: List[float] = []
    timeline_buckets: Dict[str, Dict[str, int]] = {}
    for offset in range(days):
        day = (since + timedelta(days=offset)).date().isoformat()
        timeline_buckets[day] = {"created": 0, "resolved": 0}

    for alert in alerts:
        severity = alert.severity.upper()
        if severity not in by_severity:
            by_severity[severity] = 0
        by_severity[severity] += 1

        by_type[alert.alert_type] = by_type.get(alert.alert_type, 0) + 1

        created_day = alert.created_at.date().isoformat()
        if created_day in timeline_buckets:
            timeline_buckets[created_day]["created"] += 1

        if alert.resolved and alert.resolved_at:
            resolved_day = alert.resolved_at.date().isoformat()
            if resolved_day in timeline_buckets:
                timeline_buckets[resolved_day]["resolved"] += 1
            resolution_hours.append((alert.resolved_at - alert.created_at).total_seconds() / 3600.0)

    top_types = [
        alert_type
        for alert_type, _count in sorted(by_type.items(), key=lambda item: item[1], reverse=True)[:5]
    ]

    timeline = [
        AlertAnalyticsPoint(day=day, created=counts["created"], resolved=counts["resolved"])
        for day, counts in sorted(timeline_buckets.items())
    ]

    avg_resolution_hours = None
    if resolution_hours:
        avg_resolution_hours = round(sum(resolution_hours) / len(resolution_hours), 2)

    return AlertAnalyticsResponse(
        days=days,
        total_alerts=total_alerts,
        open_alerts=open_alerts,
        resolved_alerts=resolved_alerts,
        avg_resolution_hours=avg_resolution_hours,
        by_severity=by_severity,
        by_type=by_type,
        top_types=top_types,
        timeline=timeline,
    )


@router.get("/rules", response_model=List[AlertRuleResponse], status_code=status.HTTP_200_OK)
async def list_alert_rules(
    enabled: Optional[bool] = Query(None),
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """List custom administrator-defined alert rules."""

    query = db.query(SecurityAlertRule)
    if enabled is not None:
        query = query.filter(SecurityAlertRule.enabled == enabled)

    return query.order_by(SecurityAlertRule.created_at.desc()).all()


@router.post("/rules", response_model=AlertRuleResponse, status_code=status.HTTP_201_CREATED)
async def create_alert_rule(
    payload: AlertRuleCreateRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """Create custom alert rule used by monitoring pipeline."""

    existing = db.query(SecurityAlertRule).filter(SecurityAlertRule.name == payload.name.strip()).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Alert rule name already exists")

    rule = SecurityAlertRule(
        name=payload.name.strip(),
        description=payload.description,
        alert_type=payload.alert_type.upper() if payload.alert_type else None,
        severity=payload.severity.upper() if payload.severity else None,
        keyword=payload.keyword,
        min_occurrences=payload.min_occurrences,
        window_minutes=payload.window_minutes,
        escalate_severity=payload.escalate_severity.upper(),
        enabled=payload.enabled,
        created_by=current_user.id,
        created_at=datetime.utcnow(),
        updated_at=datetime.utcnow(),
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)

    log_audit_event(
        db=db,
        action="ALERT_RULE_CREATED",
        user_id=current_user.id,
        resource_type="SECURITY_ALERT_RULE",
        resource_id=str(rule.id),
        details=f"name={rule.name}; enabled={rule.enabled}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return rule


@router.patch("/rules/{rule_id}", response_model=AlertRuleResponse, status_code=status.HTTP_200_OK)
async def update_alert_rule(
    rule_id: UUID,
    payload: AlertRuleUpdateRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """Patch alert rule fields and enable/disable behavior."""

    rule = db.query(SecurityAlertRule).filter(SecurityAlertRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert rule not found")

    if payload.description is not None:
        rule.description = payload.description
    if payload.alert_type is not None:
        rule.alert_type = payload.alert_type.upper() if payload.alert_type else None
    if payload.severity is not None:
        rule.severity = payload.severity.upper() if payload.severity else None
    if payload.keyword is not None:
        rule.keyword = payload.keyword
    if payload.min_occurrences is not None:
        rule.min_occurrences = payload.min_occurrences
    if payload.window_minutes is not None:
        rule.window_minutes = payload.window_minutes
    if payload.escalate_severity is not None:
        rule.escalate_severity = payload.escalate_severity.upper()
    if payload.enabled is not None:
        rule.enabled = payload.enabled

    rule.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(rule)

    log_audit_event(
        db=db,
        action="ALERT_RULE_UPDATED",
        user_id=current_user.id,
        resource_type="SECURITY_ALERT_RULE",
        resource_id=str(rule.id),
        details=f"enabled={rule.enabled}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return rule


@router.post("/{alert_id}/link-incident", response_model=SecurityAlertIncidentLinkResponse, status_code=status.HTTP_200_OK)
async def link_alert_to_incident(
    alert_id: UUID,
    payload: AlertIncidentLinkRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """Link alert to incident response workflow reference."""

    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Security alert not found")

    link = db.query(SecurityAlertIncidentLink).filter(SecurityAlertIncidentLink.alert_id == alert_id).first()
    if not link:
        link = SecurityAlertIncidentLink(
            alert_id=alert_id,
            incident_reference=payload.incident_reference.strip(),
            incident_status=payload.incident_status.strip().upper(),
            linked_by=current_user.id,
            linked_at=datetime.utcnow(),
            notes=payload.notes,
            updated_at=datetime.utcnow(),
        )
        db.add(link)
    else:
        link.incident_reference = payload.incident_reference.strip()
        link.incident_status = payload.incident_status.strip().upper()
        link.notes = payload.notes
        link.updated_at = datetime.utcnow()

    db.commit()
    db.refresh(link)

    log_audit_event(
        db=db,
        action="SECURITY_ALERT_INCIDENT_LINKED",
        user_id=current_user.id,
        resource_type="SECURITY_ALERT",
        resource_id=str(alert_id),
        details=f"incident_reference={link.incident_reference}; incident_status={link.incident_status}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return link


@router.get("/{alert_id}/incident", response_model=SecurityAlertIncidentLinkResponse, status_code=status.HTTP_200_OK)
async def get_alert_incident_link(
    alert_id: UUID,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """Get incident linkage details for a specific alert."""

    link = db.query(SecurityAlertIncidentLink).filter(SecurityAlertIncidentLink.alert_id == alert_id).first()
    if not link:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident link not found for alert")

    return link

@router.post("/{alert_id}/resolve", response_model=SecurityAlertResponse, status_code=status.HTTP_200_OK)
async def resolve_alert(
    alert_id: UUID,
    resolve_data: AlertResolveRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    Resolve a security alert - ADMIN ONLY
    
    Marks an alert as resolved by setting:
    - resolved = True
    - resolved_at = current timestamp
    
    This does NOT delete the alert. Alerts are append-only for forensic purposes.
    
    Security:
    - Admin role required
    - Creates audit log (SECURITY_ALERT_RESOLVED)
    - Cannot unresolve alerts
    """
    
    # Get alert
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security alert not found"
        )
    
    # Check if already resolved
    if alert.resolved:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Alert is already resolved"
        )
    
    # Mark as resolved
    alert.resolved = True
    alert.resolved_at = datetime.utcnow()
    
    db.commit()
    db.refresh(alert)
    
    # Create audit log
    log_audit_event(
        db=db,
        action="SECURITY_ALERT_RESOLVED",
        user_id=current_user.id,
        resource_type="SECURITY_ALERT",
        resource_id=str(alert_id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )
    
    link = db.query(SecurityAlertIncidentLink).filter(SecurityAlertIncidentLink.alert_id == alert_id).first()
    return _serialize_alert(alert, link)

@router.get("/{alert_id}", response_model=SecurityAlertResponse, status_code=status.HTTP_200_OK)
async def get_alert_details(
    alert_id: UUID,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    Get detailed information about a specific alert - ADMIN ONLY
    
    Security:
    - Admin role required
    """
    
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security alert not found"
        )
    
    link = db.query(SecurityAlertIncidentLink).filter(SecurityAlertIncidentLink.alert_id == alert_id).first()
    return _serialize_alert(alert, link)
