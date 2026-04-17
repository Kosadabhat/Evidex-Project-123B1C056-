"""Compliance control mapping and posture APIs (Module 15)."""

from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.core.security import CurrentUser, get_current_user, get_db, require_auditor
from app.schemas.compliance import (
    ComplianceAuditPackageResponse,
    ComplianceControlCreateRequest,
    ComplianceControlResponse,
    ComplianceControlStatusUpdateRequest,
    ComplianceMappingCreateRequest,
    ComplianceMappingResponse,
    CompliancePostureResponse,
)
from app.services.audit import get_client_ip, get_user_agent, log_audit_event
from app.services.compliance import (
    create_control,
    create_control_mapping,
    generate_compliance_audit_package,
    get_compliance_posture,
    list_controls,
    update_control_status,
)
from app.services.reports import generate_pdf_report

router = APIRouter()


def _ensure_manage_role(current_user: CurrentUser) -> None:
    if current_user.role not in ["admin", "compliance_officer"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators and compliance officers can modify compliance mappings",
        )


@router.get("/controls", response_model=List[ComplianceControlResponse], status_code=status.HTTP_200_OK)
async def list_compliance_controls_endpoint(
    standard: Optional[str] = None,
    status_filter: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_auditor),
):
    """List compliance control catalog with optional filtering."""

    return list_controls(db, standard=standard, status_filter=status_filter)


@router.post("/controls", response_model=ComplianceControlResponse, status_code=status.HTTP_201_CREATED)
async def create_compliance_control_endpoint(
    payload: ComplianceControlCreateRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Create compliance control catalog entry."""

    _ensure_manage_role(current_user)

    control = create_control(
        db,
        standard=payload.standard,
        control_id=payload.control_id,
        title=payload.title,
        description=payload.description,
        owner_role=payload.owner_role,
        status_value=payload.status,
        evidence_required=payload.evidence_required,
    )

    log_audit_event(
        db=db,
        action="COMPLIANCE_CONTROL_CREATED",
        user_id=current_user.id,
        resource_type="COMPLIANCE_CONTROL",
        resource_id=str(control.id),
        details=f"control_id={control.control_id}; standard={control.standard}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return control


@router.patch("/controls/{control_uuid}/status", response_model=ComplianceControlResponse, status_code=status.HTTP_200_OK)
async def update_compliance_control_status_endpoint(
    control_uuid: UUID,
    payload: ComplianceControlStatusUpdateRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Update compliance control implementation status."""

    _ensure_manage_role(current_user)

    control = update_control_status(
        db,
        control_uuid=control_uuid,
        status_value=payload.status,
        description=payload.description,
    )

    log_audit_event(
        db=db,
        action="COMPLIANCE_CONTROL_STATUS_UPDATED",
        user_id=current_user.id,
        resource_type="COMPLIANCE_CONTROL",
        resource_id=str(control.id),
        details=f"control_id={control.control_id}; status={control.status}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return control


@router.post("/mappings", response_model=ComplianceMappingResponse, status_code=status.HTTP_201_CREATED)
async def create_compliance_mapping_endpoint(
    payload: ComplianceMappingCreateRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Create a control-to-artifact mapping for compliance evidence."""

    _ensure_manage_role(current_user)

    mapping = create_control_mapping(
        db,
        control_uuid=payload.control_uuid,
        mapped_by=current_user.id,
        evidence_id=payload.evidence_id,
        case_id=payload.case_id,
        report_type=payload.report_type,
        report_reference=payload.report_reference,
        mapping_status=payload.mapping_status,
        notes=payload.notes,
    )

    log_audit_event(
        db=db,
        action="COMPLIANCE_MAPPING_CREATED",
        user_id=current_user.id,
        resource_type="COMPLIANCE_MAPPING",
        resource_id=str(mapping.id),
        details=(
            f"control_uuid={payload.control_uuid}; evidence_id={payload.evidence_id}; "
            f"case_id={payload.case_id}; report_type={payload.report_type}"
        ),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return mapping


@router.get("/posture", response_model=CompliancePostureResponse, status_code=status.HTTP_200_OK)
async def get_compliance_posture_endpoint(
    standard: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_auditor),
):
    """Get current compliance posture and open gap set."""

    return CompliancePostureResponse(**get_compliance_posture(db, standard_filter=standard))


@router.get("/audit-package", response_model=ComplianceAuditPackageResponse, status_code=status.HTTP_200_OK)
async def get_compliance_audit_package_endpoint(
    standard: Optional[str] = None,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_auditor),
):
    """Generate audit-ready compliance package payload."""

    package = generate_compliance_audit_package(db, standard_filter=standard)

    log_audit_event(
        db=db,
        action="COMPLIANCE_AUDIT_PACKAGE_GENERATED",
        user_id=current_user.id,
        resource_type="COMPLIANCE",
        resource_id=standard or "ALL",
        details=f"controls={package['controls_in_scope']}; mappings={package['mappings_in_scope']}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return ComplianceAuditPackageResponse(
        generated_at=package["generated_at"],
        standard_filter=package["standard_filter"],
        controls_in_scope=package["controls_in_scope"],
        mappings_in_scope=package["mappings_in_scope"],
        linked_evidence_count=package["linked_evidence_count"],
        linked_case_count=package["linked_case_count"],
        open_gap_count=package["open_gap_count"],
        recent_report_events=package["recent_report_events"],
        controls=package["controls"],
        posture=CompliancePostureResponse(**package["posture"]),
    )


@router.get("/audit-package/pdf", status_code=status.HTTP_200_OK)
async def get_compliance_audit_package_pdf_endpoint(
    standard: Optional[str] = None,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_auditor),
):
    """Generate audit-ready compliance package as PDF export."""

    package = generate_compliance_audit_package(db, standard_filter=standard)
    pdf_bytes = generate_pdf_report(package, "COMPLIANCE_AUDIT_PACKAGE")

    log_audit_event(
        db=db,
        action="COMPLIANCE_AUDIT_PACKAGE_PDF_GENERATED",
        user_id=current_user.id,
        resource_type="COMPLIANCE",
        resource_id=standard or "ALL",
        details=f"controls={package['controls_in_scope']}; mappings={package['mappings_in_scope']}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="compliance-audit-package.pdf"'},
    )
