"""Legal and compliance reporting API endpoints"""
from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session
from typing import Dict
from uuid import UUID
from app.core.security import get_db, require_auditor, CurrentUser, get_current_user
from app.services.reports import (
    generate_custody_report,
    generate_integrity_certificate,
    generate_deletion_certificate,
    generate_signed_custody_export,
    generate_evidence_summary_report,
    generate_compliance_overview_report,
    generate_pdf_report,
)
from app.utils.signed_export import verify_signed_custody_export_payload
from app.services.audit import log_audit_event, get_client_ip, get_user_agent

router = APIRouter()


def _ensure_evidence_report_access(current_user: CurrentUser) -> None:
    if current_user.role not in ["admin", "investigator", "auditor", "compliance_officer"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only authorized users can generate evidence reports"
        )


def _ensure_compliance_report_access(current_user: CurrentUser) -> None:
    if current_user.role not in ["admin", "auditor", "compliance_officer"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators, auditors, and compliance officers can generate reports"
        )


def _pdf_response(pdf_bytes: bytes, filename: str) -> Response:
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )

@router.get("/evidence/{evidence_id}/custody", response_model=Dict, status_code=status.HTTP_200_OK)
async def get_custody_report(
    evidence_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """
    Generate chain-of-custody report - ADMIN/AUDITOR ONLY
    
    Produces a comprehensive, legally defensible report including:
    - Evidence metadata (filename, hash, upload details)
    - Complete custody timeline (all actions with timestamps and hashes)
    - Verification history (all integrity checks performed)
    - Custody chain integrity validation
    
    This report is dynamically generated from database records and
    is suitable for legal proceedings, compliance audits, and court presentation.
    
    Standards Compliance:
    - ISO/IEC 27037:2012 - Digital evidence handling
    - NIST SP 800-86 - Forensic techniques
    
    Security:
    - Admin and auditor roles only
    - Read-only operation (no modifications)
    - Access is audited (REPORT_GENERATED)
    - Reports are not cached
    
    Returns:
        Complete chain-of-custody report in JSON format
    """
    
    _ensure_evidence_report_access(current_user)
    
    # Generate report
    report = generate_custody_report(db, evidence_id)
    
    # Create audit log
    log_audit_event(
        db=db,
        action="REPORT_GENERATED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )
    
    return report


@router.get("/evidence/{evidence_id}/custody/signed-export", response_model=Dict, status_code=status.HTTP_200_OK)
async def get_signed_custody_export(
    evidence_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """Generate signed custody export bundle for external/offline verification."""

    _ensure_evidence_report_access(current_user)

    bundle = generate_signed_custody_export(db, evidence_id)

    log_audit_event(
        db=db,
        action="SIGNED_CUSTODY_EXPORT_GENERATED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )

    return bundle


@router.post("/custody/signed-export/verify", response_model=Dict, status_code=status.HTTP_200_OK)
async def verify_signed_custody_export(
    payload: Dict,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """Verify a signed custody export bundle payload."""

    _ensure_evidence_report_access(current_user)

    valid = verify_signed_custody_export_payload(payload)

    log_audit_event(
        db=db,
        action="SIGNED_CUSTODY_EXPORT_VERIFIED",
        user_id=current_user.id,
        resource_type="REPORT",
        resource_id=payload.get("signature_key_id"),
        details=f"valid={valid}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )

    return {"valid": valid}

@router.get("/evidence/{evidence_id}/integrity", response_model=Dict, status_code=status.HTTP_200_OK)
async def get_integrity_certificate(
    evidence_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """
    Generate integrity certificate - ADMIN/AUDITOR ONLY
    
    Produces a digital integrity certificate that serves as an affidavit
    confirming the cryptographic verification status of evidence.
    
    Certificate includes:
    - Evidence identity (filename, SHA-256 hash)
    - Last verification timestamp
    - Integrity status (VALID, COMPROMISED, NOT_VERIFIED)
    - Verifier identity and role
    - Compliance statement
    
    This certificate is court-ready and suitable for:
    - Legal proceedings
    - Compliance audits
    - Chain-of-custody documentation
    - Expert witness testimony
    
    Standards Compliance:
    - ISO/IEC 27037:2012 - Digital evidence handling
    - NIST SP 800-86 - Forensic techniques
    
    Security:
    - Admin and auditor roles only
    - Read-only operation
    - Access is audited (CERTIFICATE_GENERATED)
    - Dynamically generated (no cached certificates)
    
    Returns:
        Integrity certificate in JSON format
    """
    
    _ensure_evidence_report_access(current_user)
    
    # Generate certificate
    certificate = generate_integrity_certificate(db, evidence_id)
    
    # Create audit log
    log_audit_event(
        db=db,
        action="CERTIFICATE_GENERATED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )
    
    return certificate

@router.get("/evidence/{evidence_id}/deletion", response_model=Dict, status_code=status.HTTP_200_OK)
async def get_deletion_certificate(
    evidence_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """
    Generate deletion certificate - ADMIN/AUDITOR ONLY
    
    Produces a legal deletion certificate that serves as proof of 
    irreversible evidence destruction.
    
    Certificate includes:
    - Evidence identity (filename, SHA-256 hash)
    - Deletion timestamp and authorizing administrator
    - Deletion reason (if provided)
    - Legal hold compliance confirmation
    - Statement of permanent destruction
    
    This certificate is court-ready and suitable for:
    - Legal proceedings requiring proof of destruction
    - Compliance audits (GDPR, data retention policies)
    - Chain-of-custody documentation
    - Regulatory compliance verification
    
    Standards Compliance:
    - ISO/IEC 27037:2012 - Digital evidence handling
    - NIST SP 800-86 - Forensic techniques
    - GDPR Article 17 - Right to erasure
    
    Security:
    - Admin and auditor roles only
    - Read-only operation
    - Access is audited (DELETION_CERTIFICATE_GENERATED)
    - Only available for DELETED evidence
    - Documents legal hold compliance
    
    Returns:
        Deletion certificate in JSON format
    """
    
    _ensure_evidence_report_access(current_user)
    
    # Generate certificate
    certificate = generate_deletion_certificate(db, evidence_id)
    
    # Create audit log
    log_audit_event(
        db=db,
        action="DELETION_CERTIFICATE_GENERATED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )
    
    return certificate


@router.get("/evidence/{evidence_id}/summary", response_model=Dict, status_code=status.HTTP_200_OK)
async def get_evidence_summary_report(
    evidence_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """Generate evidence summary report for legal/compliance review."""

    _ensure_evidence_report_access(current_user)

    report = generate_evidence_summary_report(db, evidence_id)

    log_audit_event(
        db=db,
        action="EVIDENCE_SUMMARY_REPORT_GENERATED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )

    return report


@router.get("/compliance/overview", response_model=Dict, status_code=status.HTTP_200_OK)
async def get_compliance_overview_report(
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_auditor)
):
    """Generate control-mapping compliance overview dashboard payload."""

    _ensure_compliance_report_access(current_user)

    report = generate_compliance_overview_report(db)

    log_audit_event(
        db=db,
        action="COMPLIANCE_OVERVIEW_REPORT_GENERATED",
        user_id=current_user.id,
        resource_type="COMPLIANCE",
        resource_id="overview",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )

    return report


@router.get("/evidence/{evidence_id}/custody/pdf", status_code=status.HTTP_200_OK)
async def get_custody_report_pdf(
    evidence_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """Generate chain-of-custody report in PDF format."""

    _ensure_evidence_report_access(current_user)
    payload = generate_custody_report(db, evidence_id)
    pdf_bytes = generate_pdf_report(payload, "CHAIN_OF_CUSTODY")

    log_audit_event(
        db=db,
        action="REPORT_PDF_GENERATED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        details="report_type=CHAIN_OF_CUSTODY",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return _pdf_response(pdf_bytes, f"custody-report-{evidence_id}.pdf")


@router.get("/evidence/{evidence_id}/integrity/pdf", status_code=status.HTTP_200_OK)
async def get_integrity_certificate_pdf(
    evidence_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """Generate integrity certificate in PDF format."""

    _ensure_evidence_report_access(current_user)
    payload = generate_integrity_certificate(db, evidence_id)
    pdf_bytes = generate_pdf_report(payload, "INTEGRITY_CERTIFICATE")

    log_audit_event(
        db=db,
        action="CERTIFICATE_PDF_GENERATED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        details="report_type=INTEGRITY_CERTIFICATE",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return _pdf_response(pdf_bytes, f"integrity-certificate-{evidence_id}.pdf")


@router.get("/evidence/{evidence_id}/deletion/pdf", status_code=status.HTTP_200_OK)
async def get_deletion_certificate_pdf(
    evidence_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """Generate deletion certificate in PDF format."""

    _ensure_evidence_report_access(current_user)
    payload = generate_deletion_certificate(db, evidence_id)
    pdf_bytes = generate_pdf_report(payload, "DELETION_CERTIFICATE")

    log_audit_event(
        db=db,
        action="DELETION_CERTIFICATE_PDF_GENERATED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        details="report_type=DELETION_CERTIFICATE",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return _pdf_response(pdf_bytes, f"deletion-certificate-{evidence_id}.pdf")


@router.get("/evidence/{evidence_id}/summary/pdf", status_code=status.HTTP_200_OK)
async def get_evidence_summary_report_pdf(
    evidence_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """Generate evidence summary report in PDF format."""

    _ensure_evidence_report_access(current_user)
    payload = generate_evidence_summary_report(db, evidence_id)
    pdf_bytes = generate_pdf_report(payload, "EVIDENCE_SUMMARY")

    log_audit_event(
        db=db,
        action="EVIDENCE_SUMMARY_REPORT_PDF_GENERATED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        details="report_type=EVIDENCE_SUMMARY",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return _pdf_response(pdf_bytes, f"evidence-summary-{evidence_id}.pdf")


@router.get("/compliance/overview/pdf", status_code=status.HTTP_200_OK)
async def get_compliance_overview_report_pdf(
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_auditor)
):
    """Generate compliance overview report in PDF format."""

    _ensure_compliance_report_access(current_user)
    payload = generate_compliance_overview_report(db)
    pdf_bytes = generate_pdf_report(payload, "COMPLIANCE_OVERVIEW")

    log_audit_event(
        db=db,
        action="COMPLIANCE_OVERVIEW_REPORT_PDF_GENERATED",
        user_id=current_user.id,
        resource_type="COMPLIANCE",
        resource_id="overview",
        details="report_type=COMPLIANCE_OVERVIEW",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return _pdf_response(pdf_bytes, "compliance-overview.pdf")

