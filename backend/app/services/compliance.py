"""Compliance control mapping services (Module 15)."""

from __future__ import annotations

from datetime import datetime
from typing import Optional
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.db.models import (
    AuditLog,
    Case,
    ComplianceControl,
    ComplianceControlMapping,
    Evidence,
)


DEFAULT_CONTROLS = [
    {
        "standard": "ISO27001",
        "control_id": "ISO27001-A.5.1",
        "title": "Information security policies",
        "description": "Policies for evidence handling and protection are documented and enforced.",
        "owner_role": "compliance_officer",
        "status": "IMPLEMENTED",
        "evidence_required": True,
    },
    {
        "standard": "ISO27001",
        "control_id": "ISO27001-A.12.4",
        "title": "Logging and monitoring",
        "description": "Tamper-evident audit logging and custody tracking are maintained.",
        "owner_role": "admin",
        "status": "IMPLEMENTED",
        "evidence_required": True,
    },
    {
        "standard": "NIST80053",
        "control_id": "NIST-AU-3",
        "title": "Content of audit records",
        "description": "Audit records capture who/what/when for sensitive evidence actions.",
        "owner_role": "auditor",
        "status": "IMPLEMENTED",
        "evidence_required": True,
    },
    {
        "standard": "NIST80053",
        "control_id": "NIST-SC-13",
        "title": "Cryptographic protection",
        "description": "Evidence confidentiality and integrity are protected via encryption and signatures.",
        "owner_role": "admin",
        "status": "IMPLEMENTED",
        "evidence_required": True,
    },
    {
        "standard": "GDPR",
        "control_id": "GDPR-ART17",
        "title": "Right to erasure governance",
        "description": "Controlled deletion and proof records are required for irreversible erasure.",
        "owner_role": "compliance_officer",
        "status": "IMPLEMENTED",
        "evidence_required": True,
    },
    {
        "standard": "CJIS",
        "control_id": "CJIS-5.4.1",
        "title": "Advanced authentication",
        "description": "Privileged workflows should use MFA and strict access control policies.",
        "owner_role": "admin",
        "status": "PARTIAL",
        "evidence_required": True,
    },
]


VALID_CONTROL_STATUSES = {"IMPLEMENTED", "PARTIAL", "NOT_IMPLEMENTED"}
VALID_MAPPING_STATUSES = {"LINKED", "VERIFIED", "EXCEPTION"}


def seed_default_controls(db: Session) -> None:
    """Ensure baseline control catalog exists for posture dashboards."""

    for item in DEFAULT_CONTROLS:
        exists = db.query(ComplianceControl).filter(
            ComplianceControl.control_id == item["control_id"]
        ).first()
        if exists:
            continue

        db.add(ComplianceControl(**item))

    db.commit()


def list_controls(
    db: Session,
    *,
    standard: Optional[str] = None,
    status_filter: Optional[str] = None,
) -> list[ComplianceControl]:
    """List control catalog records with optional filtering."""

    seed_default_controls(db)

    query = db.query(ComplianceControl)

    if standard:
        query = query.filter(ComplianceControl.standard == standard.upper())

    if status_filter:
        normalized = status_filter.upper()
        if normalized not in VALID_CONTROL_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid control status filter",
            )
        query = query.filter(ComplianceControl.status == normalized)

    return query.order_by(ComplianceControl.standard.asc(), ComplianceControl.control_id.asc()).all()


def create_control(
    db: Session,
    *,
    standard: str,
    control_id: str,
    title: str,
    description: Optional[str],
    owner_role: str,
    status_value: str,
    evidence_required: bool,
) -> ComplianceControl:
    """Create a control catalog entry."""

    normalized_status = status_value.upper()
    if normalized_status not in VALID_CONTROL_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid control status",
        )

    existing = db.query(ComplianceControl).filter(
        ComplianceControl.control_id == control_id.strip().upper()
    ).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Control ID already exists",
        )

    control = ComplianceControl(
        standard=standard.strip().upper(),
        control_id=control_id.strip().upper(),
        title=title.strip(),
        description=description,
        owner_role=owner_role.strip().lower(),
        status=normalized_status,
        evidence_required=evidence_required,
        created_at=datetime.utcnow(),
        updated_at=datetime.utcnow(),
    )
    db.add(control)
    db.commit()
    db.refresh(control)
    return control


def get_control_or_404(db: Session, control_uuid: UUID) -> ComplianceControl:
    control = db.query(ComplianceControl).filter(ComplianceControl.id == control_uuid).first()
    if not control:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Compliance control not found",
        )
    return control


def update_control_status(
    db: Session,
    *,
    control_uuid: UUID,
    status_value: str,
    description: Optional[str] = None,
) -> ComplianceControl:
    """Update status and optional description for a compliance control."""

    control = get_control_or_404(db, control_uuid)
    normalized_status = status_value.upper()
    if normalized_status not in VALID_CONTROL_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid control status",
        )

    control.status = normalized_status
    if description is not None:
        control.description = description
    control.updated_at = datetime.utcnow()

    db.commit()
    db.refresh(control)
    return control


def create_control_mapping(
    db: Session,
    *,
    control_uuid: UUID,
    mapped_by: UUID,
    evidence_id: Optional[UUID] = None,
    case_id: Optional[UUID] = None,
    report_type: Optional[str] = None,
    report_reference: Optional[str] = None,
    mapping_status: str = "LINKED",
    notes: Optional[str] = None,
) -> ComplianceControlMapping:
    """Create mapping from control to evidence/case/report artifacts."""

    control = get_control_or_404(db, control_uuid)

    if not any([evidence_id, case_id, report_type]):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Mapping requires at least one reference (evidence_id, case_id, or report_type)",
        )

    if evidence_id:
        evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
        if not evidence:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Referenced evidence not found",
            )

    if case_id:
        case = db.query(Case).filter(Case.id == case_id).first()
        if not case:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Referenced case not found",
            )

    normalized_mapping_status = mapping_status.upper()
    if normalized_mapping_status not in VALID_MAPPING_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid mapping status",
        )

    mapping = ComplianceControlMapping(
        control_uuid=control.id,
        evidence_id=evidence_id,
        case_id=case_id,
        report_type=report_type.strip().upper() if report_type else None,
        report_reference=report_reference,
        mapping_status=normalized_mapping_status,
        mapped_by=mapped_by,
        notes=notes,
        created_at=datetime.utcnow(),
    )

    db.add(mapping)

    if control.status == "NOT_IMPLEMENTED":
        control.status = "PARTIAL"
        control.updated_at = datetime.utcnow()

    db.commit()
    db.refresh(mapping)
    return mapping


def get_compliance_posture(db: Session, *, standard_filter: Optional[str] = None) -> dict:
    """Compute current posture and open compliance gaps."""

    controls = list_controls(db, standard=standard_filter)

    control_ids = [control.id for control in controls]
    mapping_counts: dict[UUID, int] = {control_id: 0 for control_id in control_ids}

    if control_ids:
        mappings = db.query(ComplianceControlMapping).filter(
            ComplianceControlMapping.control_uuid.in_(control_ids)
        ).all()
        for mapping in mappings:
            mapping_counts[mapping.control_uuid] = mapping_counts.get(mapping.control_uuid, 0) + 1
    else:
        mappings = []

    implemented_controls = sum(1 for c in controls if c.status == "IMPLEMENTED")
    partial_controls = sum(1 for c in controls if c.status == "PARTIAL")
    not_implemented_controls = sum(1 for c in controls if c.status == "NOT_IMPLEMENTED")

    gaps = [
        {
            "control_uuid": control.id,
            "control_id": control.control_id,
            "standard": control.standard,
            "title": control.title,
            "status": control.status,
            "mapping_count": mapping_counts.get(control.id, 0),
        }
        for control in controls
        if control.status != "IMPLEMENTED" or mapping_counts.get(control.id, 0) == 0
    ]

    total_controls = len(controls)
    coverage_percentage = round((implemented_controls / total_controls) * 100.0, 2) if total_controls else 0.0

    return {
        "generated_at": datetime.utcnow(),
        "standard_filter": standard_filter.upper() if standard_filter else None,
        "total_controls": total_controls,
        "implemented_controls": implemented_controls,
        "partial_controls": partial_controls,
        "not_implemented_controls": not_implemented_controls,
        "total_mappings": len(mappings),
        "coverage_percentage": coverage_percentage,
        "open_gaps": gaps,
    }


def generate_compliance_audit_package(db: Session, *, standard_filter: Optional[str] = None) -> dict:
    """Build an audit-ready package payload for export and legal review."""

    controls = list_controls(db, standard=standard_filter)
    control_ids = [control.id for control in controls]

    mappings_query = db.query(ComplianceControlMapping)
    if control_ids:
        mappings_query = mappings_query.filter(ComplianceControlMapping.control_uuid.in_(control_ids))
    else:
        mappings_query = mappings_query.filter(ComplianceControlMapping.id == None)  # empty scope

    mappings = mappings_query.order_by(ComplianceControlMapping.created_at.desc()).all()

    linked_evidence_count = len({mapping.evidence_id for mapping in mappings if mapping.evidence_id})
    linked_case_count = len({mapping.case_id for mapping in mappings if mapping.case_id})

    recent_report_events = db.query(AuditLog).filter(
        AuditLog.action.in_([
            "REPORT_GENERATED",
            "CERTIFICATE_GENERATED",
            "DELETION_CERTIFICATE_GENERATED",
            "SIGNED_CUSTODY_EXPORT_GENERATED",
            "COMPLIANCE_OVERVIEW_REPORT_GENERATED",
            "EVIDENCE_SUMMARY_REPORT_GENERATED",
        ])
    ).order_by(AuditLog.timestamp.desc()).limit(25).all()

    posture = get_compliance_posture(db, standard_filter=standard_filter)

    return {
        "generated_at": datetime.utcnow(),
        "standard_filter": standard_filter.upper() if standard_filter else None,
        "controls_in_scope": len(controls),
        "mappings_in_scope": len(mappings),
        "linked_evidence_count": linked_evidence_count,
        "linked_case_count": linked_case_count,
        "open_gap_count": len(posture["open_gaps"]),
        "recent_report_events": [
            {
                "action": event.action,
                "timestamp": event.timestamp,
                "resource_type": event.resource_type,
                "resource_id": event.resource_id,
                "user_id": event.user_id,
            }
            for event in recent_report_events
        ],
        "controls": controls,
        "posture": posture,
    }
