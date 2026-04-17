"""Evidence management API endpoints"""
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, status, UploadFile, File, Request, Form
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from typing import Optional, List, Literal
from uuid import UUID, uuid4
from app.db.models import Evidence, EvidenceProvenance, QuarantineRecord, KeyRecoveryEvent, User, CustodyTransfer, Case
from app.schemas.evidence import (
    EvidenceUploadResponse,
    EvidenceResponse,
    IntegrityVerificationResponse,
    EvidenceProvenanceResponse,
    QuarantineRecordResponse,
    QuarantineStatusUpdateRequest,
    KeyRotationResponse,
    BreakGlassKeyRecoveryRequest,
    BreakGlassKeyRecoveryResponse,
    EvidenceSignatureVerificationResponse,
    EvidenceSealResponse,
    IntegrityProfilesResponse,
    IntegrityVerificationProfile,
    BulkIntegrityVerifyRequest,
    BulkIntegrityVerifyResponse,
    BulkIntegrityVerificationItem,
    IntegrityTrendResponse,
    IntegrityTrendPoint,
    IntegrityMonitorRuntimeResponse,
    IntegrityMonitorRunResponse,
    IntegrityMonitorRunHistoryResponse,
    IntegrityDriftTrendResponse,
    IntegrityDriftPoint,
)
from app.schemas.custody import (
    CustodyLogResponse,
    CustodyTimelineResponse,
    CustodyTransferRequest,
    CustodyTransferDecisionRequest,
    CustodyTransferResponse,
)
from app.schemas.lifecycle import (
    LifecycleStatusResponse,
    DeleteConfirmRequest,
    DeletionApprovalRequest,
    DeletionApprovalResponse,
    DeletionApprovalStatusResponse,
    KeyDestructionProofResponse,
    RetentionEnforcementResponse,
)
from app.core.security import get_db, require_investigator, require_auditor, require_admin, CurrentUser, get_current_user
from app.services.crypto import compute_sha256, encrypt_file, generate_encryption_key
from app.services.storage import save_encrypted_file, save_quarantined_file
from app.services.audit import log_audit_event, get_client_ip, get_user_agent
from app.services.custody import log_custody_event, verify_custody_chain
from app.services.custody import request_custody_transfer, respond_to_custody_transfer
from app.services.integrity import (
    verify_evidence_integrity,
    get_integrity_profiles,
    select_evidence_for_bulk_verification,
    get_integrity_trends,
    classify_evidence_class,
)
from app.services.integrity_monitor import (
    run_integrity_monitor_cycle,
    list_monitor_runs,
    get_integrity_drift_trends,
    get_integrity_monitor_runtime_state,
)
from app.services.key_management import (
    upsert_evidence_data_key,
    rotate_evidence_data_key,
    break_glass_recover_wrapped_key,
)
from app.services.evidence_sealing import (
    sign_evidence_at_intake,
    add_evidence_signature_approval,
    verify_evidence_signature,
    seal_evidence,
)
from app.services.kms import get_kms_provider
from app.services.security_monitor import (
    detect_mass_evidence_access,
    detect_integrity_failure,
    create_security_alert,
    Severity,
)
from app.services.lifecycle import (
    archive_evidence,
    apply_legal_hold,
    remove_legal_hold,
    secure_delete_evidence,
    initialize_retention,
    create_deletion_approval,
    get_deletion_approval_status,
    get_latest_key_destruction_proof,
    enforce_retention_policy,
)
from app.services.hash_migration import maybe_store_upload_migration_hash
from app.services.zero_trust import require_fresh_authentication, validate_context
from app.services.risk_scoring import update_risk_score
from app.services.malware_scan import scan_for_malware
from app.utils.magic_number import validate_magic_number
from app.core.config import MAX_FILE_SIZE, ALLOWED_FILE_TYPES, MASTER_ENCRYPTION_KEY, ENCRYPTION_KEY_ID

router = APIRouter()


def _ensure_evidence_read_access(current_user: CurrentUser) -> None:
    if current_user.role not in ["admin", "investigator", "auditor", "compliance_officer"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions to access evidence",
        )

@router.get("/", response_model=List[EvidenceResponse], status_code=status.HTTP_200_OK)
async def list_evidence(
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """
    List all evidence - INVESTIGATOR/AUDITOR ONLY
    
    Returns list of all evidence metadata in the system.
    Ordered by creation date (newest first).
    """
    _ensure_evidence_read_access(current_user)
    evidence_list = db.query(Evidence).order_by(Evidence.created_at.desc()).all()
    return evidence_list

@router.post("/upload", response_model=EvidenceUploadResponse, status_code=status.HTTP_201_CREATED)
async def upload_evidence(
    file: UploadFile = File(...),
    source_system: Optional[str] = Form(None),
    source_reference: Optional[str] = Form(None),
    acquisition_method: Optional[str] = Form(None),
    collector_name: Optional[str] = Form(None),
    collected_at: Optional[datetime] = Form(None),
    chain_notes: Optional[str] = Form(None),
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_investigator)
):
    """
    Upload digital evidence securely - INVESTIGATOR ONLY
    
    Process:
    1. Validate file (size, type)
    2. Read file content
    3. Compute SHA-256 hash (integrity fingerprint)
    4. Encrypt file using AES-256
    5. Store encrypted file
    6. Create database record
    7. Log audit event
    """
    
    # Validate file is not empty
    if not file.filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No file provided"
        )
    
    # Read file content
    file_content = await file.read()
    
    # Validate file is not empty
    if len(file_content) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File is empty"
        )
    
    # Validate file size
    if len(file_content) > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File size exceeds maximum allowed size of {MAX_FILE_SIZE / (1024*1024):.0f}MB"
        )
    
    # Validate file type
    if file.content_type not in ALLOWED_FILE_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File type '{file.content_type}' is not allowed"
        )

    # Validate file content signature to prevent MIME spoofing.
    magic_valid, magic_reason = validate_magic_number(file_content, file.content_type or "application/octet-stream", file.filename)
    if not magic_valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=magic_reason,
        )
    
    # Step 1: Compute SHA-256 hash of ORIGINAL file (before encryption)
    sha256_hash = compute_sha256(file_content)
    
    # Check if evidence with same hash already exists
    existing_evidence = db.query(Evidence).filter(Evidence.sha256_hash == sha256_hash).first()
    if existing_evidence:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Evidence with identical content already exists"
        )

    malware_scan = scan_for_malware(file_content, file.filename or "", file.content_type or "application/octet-stream")
    if malware_scan.status != "CLEAN":
        quarantine_id = uuid4()
        encrypted_quarantine = encrypt_file(file_content, MASTER_ENCRYPTION_KEY)
        quarantine_path = save_quarantined_file(quarantine_id, encrypted_quarantine)

        quarantine_record = QuarantineRecord(
            id=quarantine_id,
            original_filename=file.filename,
            file_type=file.content_type,
            file_size=len(file_content),
            sha256_hash=sha256_hash,
            severity=malware_scan.severity,
            reason=f"{malware_scan.reason}; indicators={','.join(malware_scan.indicators)}",
            status="QUARANTINED",
            storage_path=quarantine_path,
            uploaded_by=current_user.id,
        )
        db.add(quarantine_record)
        db.commit()

        log_audit_event(
            db=db,
            action="EVIDENCE_QUARANTINED",
            user_id=current_user.id,
            resource_type="QUARANTINE",
            resource_id=str(quarantine_record.id),
            details=quarantine_record.reason,
            ip_address=get_client_ip(request) if request else None,
            user_agent=get_user_agent(request) if request else None,
        )

        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={
                "id": None,
                "filename": file.filename,
                "file_type": file.content_type,
                "file_size": len(file_content),
                "sha256_hash": sha256_hash,
                "encrypted": True,
                "uploaded_by": str(current_user.id),
                "created_at": quarantine_record.created_at.isoformat(),
                "status": "QUARANTINED",
                "quarantined": True,
                "quarantine_id": str(quarantine_record.id),
                "quarantine_reason": quarantine_record.reason,
                "quarantine_severity": quarantine_record.severity,
            },
        )
    
    # Step 2: Encrypt file content using per-evidence data key (envelope encryption)
    kms_provider = get_kms_provider()
    data_encryption_key = generate_encryption_key()
    encrypted_content = encrypt_file(file_content, data_encryption_key)
    
    # Step 3: Create evidence record
    evidence = Evidence(
        filename=file.filename,
        file_type=file.content_type,
        file_size=len(file_content),
        sha256_hash=sha256_hash,
        encrypted=True,
        uploaded_by=current_user.id,
        storage_path=""  # Will be set after saving
    )

    initialize_retention(evidence)
    
    # Add to DB to get the ID
    db.add(evidence)
    db.flush()  # Get the ID without committing
    
    # Step 4: Save encrypted file to storage
    storage_path = save_encrypted_file(evidence.id, encrypted_content)
    evidence.storage_path = storage_path

    # Step 5: Wrap and persist per-evidence key metadata (key access audited).
    upsert_evidence_data_key(
        db=db,
        evidence_id=evidence.id,
        data_key=data_encryption_key,
        kms_provider=kms_provider,
        actor_user_id=current_user.id,
        action="DEK_WRAPPED_INITIAL_UPLOAD",
    )

    # Step 5b: Sign evidence manifest so legal workflows can verify authenticity later.
    sign_evidence_at_intake(db=db, evidence=evidence, signed_by=current_user.id)

    # Step 5c: If dual-hash migration is enabled, enroll migration hash at intake.
    migration_hash_info = maybe_store_upload_migration_hash(db, evidence.id, file_content)
    
    # Commit to database
    has_provenance = any([
        source_system,
        source_reference,
        acquisition_method,
        collector_name,
        collected_at,
        chain_notes,
    ])

    if has_provenance:
        db.add(
            EvidenceProvenance(
                evidence_id=evidence.id,
                source_system=source_system,
                source_reference=source_reference,
                acquisition_method=acquisition_method,
                collector_name=collector_name,
                collected_at=collected_at,
                chain_notes=chain_notes,
            )
        )

    db.commit()
    db.refresh(evidence)
    
    # Step 6: Create audit log
    log_audit_event(
        db=db,
        action="EVIDENCE_UPLOADED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence.id),
        details=(
            f"dual_hash_enrolled={bool(migration_hash_info)};"
            f"migration_algorithm={migration_hash_info['algorithm'] if migration_hash_info else 'none'}"
        ),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )
    
    # Step 7: Create custody log (chain of custody)
    log_custody_event(
        db=db,
        evidence_id=evidence.id,
        action="UPLOAD",
        performed_by=current_user.id
    )
    
    return evidence


@router.get("/{evidence_id}/provenance", response_model=EvidenceProvenanceResponse, status_code=status.HTTP_200_OK)
async def get_evidence_provenance(
    evidence_id: UUID,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    _ensure_evidence_read_access(current_user)

    provenance = db.query(EvidenceProvenance).filter(EvidenceProvenance.evidence_id == evidence_id).first()
    if not provenance:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Provenance metadata not found for this evidence",
        )

    return provenance


@router.get("/quarantine", response_model=List[QuarantineRecordResponse], status_code=status.HTTP_200_OK)
async def list_quarantine_records(
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_auditor),
):
    records = db.query(QuarantineRecord).order_by(QuarantineRecord.created_at.desc()).all()
    return records


@router.patch("/quarantine/{quarantine_id}", response_model=QuarantineRecordResponse, status_code=status.HTTP_200_OK)
async def update_quarantine_record(
    quarantine_id: UUID,
    payload: QuarantineStatusUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    record = db.query(QuarantineRecord).filter(QuarantineRecord.id == quarantine_id).first()
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Quarantine record not found",
        )

    record.status = payload.status
    record.review_notes = payload.review_notes
    record.reviewed_by = current_user.id
    record.reviewed_at = datetime.utcnow()

    db.commit()
    db.refresh(record)

    log_audit_event(
        db=db,
        action="QUARANTINE_REVIEWED",
        user_id=current_user.id,
        resource_type="QUARANTINE",
        resource_id=str(record.id),
        details=f"status={record.status}; notes={record.review_notes or ''}",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )

    return record

@router.get("/{evidence_id}", response_model=EvidenceResponse, status_code=status.HTTP_200_OK)
async def get_evidence_metadata(
    evidence_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """
    Get evidence metadata - INVESTIGATOR/AUDITOR ONLY
    
    Returns metadata about the evidence without downloading the file.
    This view automatically creates a custody log entry (VIEW action).
    
    Security:
    - Access restricted to investigators and auditors
    - Creates custody log for accountability
    - Creates audit log for full traceability
    """
    
    _ensure_evidence_read_access(current_user)

    # Check if evidence exists
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    
    if not evidence:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence not found"
        )
    
    # Create custody log (VIEW action)
    log_custody_event(
        db=db,
        evidence_id=evidence.id,
        action="VIEW",
        performed_by=current_user.id
    )
    
    # Create audit log
    log_audit_event(
        db=db,
        action="EVIDENCE_VIEWED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence.id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )
    
    # Check for mass evidence access
    detect_mass_evidence_access(db, current_user.id)
    
    return evidence


@router.get("/{evidence_id}/custody/transfers", response_model=List[CustodyTransferResponse], status_code=status.HTTP_200_OK)
async def list_custody_transfers(
    evidence_id: UUID,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """List custody transfer requests for an evidence item."""

    _ensure_evidence_read_access(current_user)

    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence not found"
        )

    transfers = db.query(CustodyTransfer).filter(
        CustodyTransfer.evidence_id == evidence_id
    ).order_by(CustodyTransfer.requested_at.desc()).all()
    return transfers


@router.post("/{evidence_id}/custody/transfers", response_model=CustodyTransferResponse, status_code=status.HTTP_201_CREATED)
async def create_custody_transfer_request(
    evidence_id: UUID,
    payload: CustodyTransferRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """Create a custody transfer request in PENDING state."""

    if current_user.role not in ["admin", "investigator"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only investigators and administrators can request custody transfers"
        )

    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence not found"
        )

    if current_user.role != "admin" and evidence.uploaded_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the current custodian can request transfer for this evidence"
        )

    if payload.requested_to == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot transfer custody to yourself"
        )

    target_user = db.query(User).filter(User.id == payload.requested_to).first()
    if not target_user or not target_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target user not found or inactive"
        )

    try:
        transfer = request_custody_transfer(
            db=db,
            evidence_id=evidence_id,
            requested_by=current_user.id,
            requested_to=payload.requested_to,
            reason=payload.reason,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc)
        ) from exc

    log_audit_event(
        db=db,
        action="CUSTODY_TRANSFER_REQUESTED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        details=f"requested_to={payload.requested_to}; reason={payload.reason or ''}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return transfer


@router.patch("/custody/transfers/{transfer_id}", response_model=CustodyTransferResponse, status_code=status.HTTP_200_OK)
async def respond_custody_transfer_request(
    transfer_id: UUID,
    payload: CustodyTransferDecisionRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """Accept or reject a pending custody transfer request."""

    transfer = db.query(CustodyTransfer).filter(CustodyTransfer.id == transfer_id).first()
    if not transfer:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Custody transfer request not found"
        )

    if transfer.status != "PENDING":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Only pending transfer requests can be acted on"
        )

    if current_user.role != "admin" and current_user.id != transfer.requested_to:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the designated recipient or an administrator can act on this request"
        )

    try:
        updated = respond_to_custody_transfer(
            db=db,
            transfer=transfer,
            responder_id=current_user.id,
            accept=payload.decision == "ACCEPT",
            response_notes=payload.response_notes,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc)
        ) from exc

    log_audit_event(
        db=db,
        action="CUSTODY_TRANSFER_DECISION",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(updated.evidence_id),
        details=f"transfer_id={transfer_id}; decision={payload.decision}; notes={payload.response_notes or ''}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return updated

@router.get("/{evidence_id}/custody", response_model=CustodyTimelineResponse, status_code=status.HTTP_200_OK)
async def get_custody_timeline(
    evidence_id: UUID,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_auditor)
):
    """
    Get full chain of custody timeline for evidence - ADMIN/AUDITOR ONLY
    
    Returns chronological list of all custody events and verifies chain integrity.
    
    Security:
    - Admin and auditor roles only
    - Verifies cryptographic hash chain
    - Provides tamper detection
    - Critical for legal defensibility
    """
    
    # Additional permission check for admin role
    if current_user.role not in ["admin", "auditor", "compliance_officer"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators, auditors, and compliance officers can view custody timeline"
        )
    
    # Check if evidence exists
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    
    if not evidence:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence not found"
        )
    
    # Get custody logs for this evidence
    from app.db.models import CustodyLog
    custody_logs = db.query(CustodyLog)\
        .filter(CustodyLog.evidence_id == evidence_id)\
        .order_by(CustodyLog.timestamp.asc())\
        .all()
    
    # Verify chain integrity
    chain_valid = verify_custody_chain(db, evidence_id)
    
    return CustodyTimelineResponse(
        evidence_id=evidence_id,
        chain_valid=chain_valid,
        custody_events=custody_logs
    )

@router.post("/{evidence_id}/verify", response_model=IntegrityVerificationResponse, status_code=status.HTTP_200_OK)
async def verify_evidence(
    evidence_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_investigator)
):
    """
    Verify evidence integrity - INVESTIGATOR/AUDITOR ONLY
    
    Process:
    1. Read encrypted evidence file from storage
    2. Decrypt in memory (no plaintext file created)
    3. Recompute SHA-256 hash of decrypted content
    4. Compare with original stored hash
    5. Create custody log (VERIFY action)
    6. Create audit log (EVIDENCE_VERIFIED)
    
    Returns:
    - evidence_id
    - original_hash (stored in database)
    - computed_hash (freshly computed)
    - integrity_status (VALID, COMPROMISED, FILE_MISSING, DECRYPTION_FAILED)
    - verification_timestamp
    
    Security:
    - Decryption happens in memory only
    - No modification of evidence
    - All verification attempts are logged
    - Role-based access control enforced
    """
    
    # Additional permission check for auditor role
    if current_user.role not in ["investigator", "auditor", "admin", "compliance_officer"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only investigators, auditors, compliance officers, and administrators can verify evidence"
        )
    
    # Check if evidence exists
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    
    if not evidence:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence not found"
        )
    
    # Perform integrity verification
    verification_result = verify_evidence_integrity(db, evidence_id, verifier_user_id=current_user.id)
    
    # Create custody log (VERIFY action)
    # Must be logged even if verification fails
    log_custody_event(
        db=db,
        evidence_id=evidence_id,
        action="VERIFY",
        performed_by=current_user.id
    )
    
    # Create audit log
    # Must be logged even if verification fails
    log_audit_event(
        db=db,
        action="EVIDENCE_VERIFIED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        details=(
            f"status={verification_result['integrity_status']};"
            f"file_size={verification_result.get('file_size')};bulk=false"
            f";dual_hash_enabled={verification_result.get('dual_hash_enabled', False)}"
            f";secondary_status={verification_result.get('secondary_status') or 'none'}"
            f";secondary_algorithm={verification_result.get('secondary_algorithm') or 'none'}"
        ),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )
    
    # Check for integrity failure (CRITICAL alert)
    if verification_result["integrity_status"] == "COMPROMISED":
        detect_integrity_failure(db, evidence_id, current_user.id)
    
    # Check for mass evidence access
    detect_mass_evidence_access(db, current_user.id)
    
    # If file is missing, return 500 error (critical system issue)
    if verification_result["integrity_status"] == "FILE_MISSING":
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Evidence file missing from storage: {verification_result.get('error', 'Unknown error')}"
        )
    
    return verification_result


@router.get("/{evidence_id}/signature/verify", response_model=EvidenceSignatureVerificationResponse, status_code=status.HTTP_200_OK)
async def verify_evidence_signature_endpoint(
    evidence_id: UUID,
    required_signatures: int = 2,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Verify evidence digital signature payload against canonical evidence metadata."""

    _ensure_evidence_read_access(current_user)

    signature_result = verify_evidence_signature(
        db=db,
        evidence_id=evidence_id,
        required_signatures=required_signatures,
    )

    log_audit_event(
        db=db,
        action="EVIDENCE_SIGNATURE_VERIFIED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        details=(
            f"signature_present={signature_result['signature_present']};"
            f"signature_valid={signature_result['signature_valid']};"
            f"sealed={signature_result['sealed']}"
        ),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    if signature_result["signature_present"] and not signature_result["signature_valid"]:
        create_security_alert(
            db=db,
            alert_type="EVIDENCE_SIGNATURE_INVALID",
            severity=Severity.HIGH,
            description=(
                "Evidence signature verification failed for "
                f"evidence_id={evidence_id}"
            ),
            user_id=current_user.id,
        )

    return EvidenceSignatureVerificationResponse(**signature_result)


@router.post("/{evidence_id}/signature/approve", response_model=EvidenceSignatureVerificationResponse, status_code=status.HTTP_200_OK)
async def approve_evidence_signature_endpoint(
    evidence_id: UUID,
    required_signatures: int = 2,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Add co-signature approval for sealing workflow (multi-signature control)."""

    if current_user.role not in ["admin", "auditor", "compliance_officer"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators, auditors, and compliance officers can co-sign evidence",
        )

    approval = add_evidence_signature_approval(
        db=db,
        evidence_id=evidence_id,
        signer_id=current_user.id,
        signer_role=current_user.role,
    )

    log_audit_event(
        db=db,
        action="EVIDENCE_SIGNATURE_APPROVED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        details=f"approval_id={approval.id}; signer_role={current_user.role}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    verification_payload = verify_evidence_signature(
        db=db,
        evidence_id=evidence_id,
        required_signatures=required_signatures,
    )
    return EvidenceSignatureVerificationResponse(**verification_payload)


@router.post("/{evidence_id}/seal", response_model=EvidenceSealResponse, status_code=status.HTTP_200_OK)
async def seal_evidence_endpoint(
    evidence_id: UUID,
    required_signatures: int = 2,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    """Seal evidence after successful signature and integrity verification."""

    if current_user.role not in ["admin", "auditor", "compliance_officer"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators, auditors, and compliance officers can seal evidence",
        )

    result = seal_evidence(
        db=db,
        evidence_id=evidence_id,
        sealed_by=current_user.id,
        required_signatures=required_signatures,
    )

    log_custody_event(
        db=db,
        evidence_id=evidence_id,
        action="SEALED",
        performed_by=current_user.id,
    )
    log_audit_event(
        db=db,
        action="EVIDENCE_SEALED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        details=(
            f"signature_key_id={result['signature_key_id']};"
            f"integrity_status={result['integrity_status']};"
            f"required_signatures={result['required_signatures']};"
            f"total_valid_signatures={result['total_valid_signatures']}"
        ),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return EvidenceSealResponse(
        **result,
        message="Evidence sealed successfully after signature and integrity checks",
    )


@router.get("/verify/profiles", response_model=IntegrityProfilesResponse, status_code=status.HTTP_200_OK)
async def list_integrity_profiles(
    current_user: CurrentUser = Depends(get_current_user)
):
    """List available integrity verification policy profiles by evidence class."""

    if current_user.role not in ["admin", "investigator", "auditor", "compliance_officer"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions to access integrity verification profiles"
        )

    profiles = [
        IntegrityVerificationProfile(
            name=name,
            description=data["description"],
            max_items=data["max_items"],
            evidence_classes=data["evidence_classes"],
        )
        for name, data in get_integrity_profiles().items()
    ]

    return IntegrityProfilesResponse(profiles=profiles)


@router.post("/verify/bulk", response_model=BulkIntegrityVerifyResponse, status_code=status.HTTP_200_OK)
async def bulk_verify_evidence(
    payload: BulkIntegrityVerifyRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """Run bulk integrity verification across case and/or date range filters."""

    if current_user.role not in ["admin", "investigator", "auditor", "compliance_officer"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions to run bulk integrity verification"
        )

    if payload.start_time and payload.end_time and payload.start_time > payload.end_time:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="start_time must be less than or equal to end_time"
        )

    if payload.case_id:
        case_exists = db.query(Case).filter(Case.id == payload.case_id).first()
        if not case_exists:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Case not found"
            )

    try:
        selected_evidence = select_evidence_for_bulk_verification(
            db=db,
            profile_name=payload.profile,
            case_id=payload.case_id,
            start_time=payload.start_time,
            end_time=payload.end_time,
            max_items_override=payload.max_items,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc)
        ) from exc

    results: List[BulkIntegrityVerificationItem] = []
    status_counts = {
        "VALID": 0,
        "COMPROMISED": 0,
        "FILE_MISSING": 0,
        "DECRYPTION_FAILED": 0,
        "UNKNOWN": 0,
    }

    for evidence in selected_evidence:
        verification_result = verify_evidence_integrity(db, evidence.id, verifier_user_id=current_user.id)

        status_value = verification_result.get("integrity_status", "UNKNOWN")
        if status_value not in status_counts:
            status_value = "UNKNOWN"
        status_counts[status_value] += 1

        log_custody_event(
            db=db,
            evidence_id=evidence.id,
            action="VERIFY",
            performed_by=current_user.id
        )

        log_audit_event(
            db=db,
            action="EVIDENCE_VERIFIED",
            user_id=current_user.id,
            resource_type="EVIDENCE",
            resource_id=str(evidence.id),
            details=(
                f"status={status_value};"
                f"file_size={verification_result.get('file_size')};"
                f"bulk=true;profile={payload.profile};"
                f"dual_hash_enabled={verification_result.get('dual_hash_enabled', False)};"
                f"secondary_status={verification_result.get('secondary_status') or 'none'};"
                f"secondary_algorithm={verification_result.get('secondary_algorithm') or 'none'}"
            ),
            ip_address=get_client_ip(request) if request else None,
            user_agent=get_user_agent(request) if request else None
        )

        if status_value == "COMPROMISED":
            detect_integrity_failure(db, evidence.id, current_user.id)

        results.append(
            BulkIntegrityVerificationItem(
                evidence_id=verification_result["evidence_id"],
                integrity_status=status_value,
                original_hash=verification_result.get("original_hash"),
                computed_hash=verification_result.get("computed_hash"),
                verification_timestamp=verification_result["verification_timestamp"],
                file_size=verification_result.get("file_size"),
                evidence_class=classify_evidence_class(evidence.file_type),
                primary_algorithm=verification_result.get("primary_algorithm"),
                secondary_algorithm=verification_result.get("secondary_algorithm"),
                secondary_original_hash=verification_result.get("secondary_original_hash"),
                secondary_computed_hash=verification_result.get("secondary_computed_hash"),
                secondary_status=verification_result.get("secondary_status"),
                dual_hash_enabled=bool(verification_result.get("dual_hash_enabled", False)),
                error=verification_result.get("error"),
            )
        )

    detect_mass_evidence_access(db, current_user.id)

    return BulkIntegrityVerifyResponse(
        profile=payload.profile,
        case_id=payload.case_id,
        start_time=payload.start_time,
        end_time=payload.end_time,
        total_selected=len(selected_evidence),
        total_verified=len(results),
        status_counts=status_counts,
        results=results,
    )


@router.get("/verify/trends", response_model=IntegrityTrendResponse, status_code=status.HTTP_200_OK)
async def get_integrity_verification_trends(
    days: int = 30,
    case_id: Optional[UUID] = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """Get historical integrity verification trends by day."""

    if current_user.role not in ["admin", "investigator", "auditor", "compliance_officer"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions to access integrity trends"
        )

    if case_id:
        case_exists = db.query(Case).filter(Case.id == case_id).first()
        if not case_exists:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Case not found"
            )

    try:
        trend_data = get_integrity_trends(db=db, days=days, case_id=case_id)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc)
        ) from exc

    points = [IntegrityTrendPoint(**point) for point in trend_data["points"]]

    return IntegrityTrendResponse(
        days=days,
        case_id=case_id,
        points=points,
        summary=trend_data["summary"],
    )


@router.get("/monitor/runtime", response_model=IntegrityMonitorRuntimeResponse, status_code=status.HTTP_200_OK)
async def get_integrity_monitor_runtime(
    current_user: CurrentUser = Depends(get_current_user)
):
    """Get current integrity monitor runtime state and configured policies."""

    if current_user.role not in ["admin", "auditor", "compliance_officer"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions to view monitor runtime state"
        )

    return IntegrityMonitorRuntimeResponse(**get_integrity_monitor_runtime_state())


@router.post("/monitor/run", response_model=IntegrityMonitorRunResponse, status_code=status.HTTP_200_OK)
async def trigger_integrity_monitor_run(
    profile: Literal["STANDARD", "CASE_TRIAGE", "FORENSIC_STRICT"] = "STANDARD",
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """Trigger immediate monitor cycle manually (admin-only)."""

    result = run_integrity_monitor_cycle(db=db, profile=profile, triggered_by="MANUAL")

    log_audit_event(
        db=db,
        action="INTEGRITY_MONITOR_MANUAL_TRIGGER",
        user_id=current_user.id,
        resource_type="INTEGRITY_MONITOR",
        resource_id=result["run_id"],
        details=f"profile={profile}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return IntegrityMonitorRunResponse(**result)


@router.get("/monitor/runs", response_model=IntegrityMonitorRunHistoryResponse, status_code=status.HTTP_200_OK)
async def get_integrity_monitor_runs(
    days: int = 7,
    profile: Optional[Literal["STANDARD", "CASE_TRIAGE", "FORENSIC_STRICT"]] = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """List monitor run history for operational review and drift analysis."""

    if current_user.role not in ["admin", "auditor", "compliance_officer"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions to view monitor run history"
        )

    runs = list_monitor_runs(db=db, days=days, profile=profile)
    payload_runs = [
        IntegrityMonitorRunResponse(
            run_id=str(run.id),
            profile=run.profile,
            status=run.status,
            total_selected=run.total_selected,
            total_checked=run.total_checked,
            valid_count=run.valid_count,
            compromised_count=run.compromised_count,
            file_missing_count=run.file_missing_count,
            decryption_failed_count=run.decryption_failed_count,
            unknown_count=run.unknown_count,
            retry_count=run.retry_count,
            started_at=run.started_at,
            completed_at=run.completed_at,
            duration_ms=run.duration_ms,
            error_details=run.error_details,
        )
        for run in runs
    ]

    return IntegrityMonitorRunHistoryResponse(days=days, profile=profile, runs=payload_runs)


@router.get("/monitor/drift", response_model=IntegrityDriftTrendResponse, status_code=status.HTTP_200_OK)
async def get_integrity_monitor_drift(
    days: int = 30,
    profile: Optional[Literal["STANDARD", "CASE_TRIAGE", "FORENSIC_STRICT"]] = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user)
):
    """Get integrity drift trend points and SLA-like run success metrics."""

    if current_user.role not in ["admin", "auditor", "compliance_officer"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions to view monitor drift analytics"
        )

    try:
        trend_data = get_integrity_drift_trends(db=db, days=days, profile=profile)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc)
        ) from exc

    points = [IntegrityDriftPoint(**point) for point in trend_data["points"]]
    return IntegrityDriftTrendResponse(days=days, profile=profile, points=points, summary=trend_data["summary"])


@router.post("/{evidence_id}/rotate-key", response_model=KeyRotationResponse, status_code=status.HTTP_200_OK)
async def rotate_evidence_key_endpoint(
    evidence_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """Rotate per-evidence data key and re-encrypt ciphertext in place (ADMIN only)."""

    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence not found"
        )

    key_record = rotate_evidence_data_key(
        db=db,
        evidence=evidence,
        actor_user_id=current_user.id,
        kms_provider=get_kms_provider(),
        legacy_fallback_key=MASTER_ENCRYPTION_KEY,
        legacy_fallback_key_id=ENCRYPTION_KEY_ID,
    )
    db.commit()
    db.refresh(key_record)

    log_audit_event(
        db=db,
        action="EVIDENCE_KEY_ROTATED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        details=f"key_id={key_record.wrapping_key_id}; version={key_record.version}; algorithm={key_record.algorithm}",
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return KeyRotationResponse(
        evidence_id=evidence_id,
        key_id=key_record.wrapping_key_id,
        algorithm=key_record.algorithm,
        version=key_record.version,
        rotated_at=key_record.rotated_at or key_record.created_at,
    )


@router.post("/{evidence_id}/keys/break-glass-recover", response_model=BreakGlassKeyRecoveryResponse, status_code=status.HTTP_200_OK)
async def break_glass_key_recovery_endpoint(
    evidence_id: UUID,
    payload: BreakGlassKeyRecoveryRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """Emergency key recovery with governance controls (admin + fresh-auth + reason + ticket)."""

    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence not found"
        )

    require_fresh_authentication(db, current_user.id, max_age_minutes=5)
    validate_context(db, current_user.id, "BREAK_GLASS_KEY_RECOVERY", request)

    try:
        recovery_result = break_glass_recover_wrapped_key(
            db=db,
            evidence_id=evidence_id,
            actor_user_id=current_user.id,
            kms_provider=get_kms_provider(),
            emergency_wrapping_key=MASTER_ENCRYPTION_KEY,
            emergency_key_id=ENCRYPTION_KEY_ID,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    event = KeyRecoveryEvent(
        evidence_id=evidence_id,
        requested_by=current_user.id,
        reason=payload.reason,
        ticket_reference=payload.ticket_reference,
        status="EXECUTED" if recovery_result.recovery_performed else "NOOP",
        recovery_method="BREAK_GLASS_EMERGENCY_REWRAP",
        key_id_before=recovery_result.key_id_before,
        key_id_after=recovery_result.key_id_after,
        version_before=recovery_result.version_before,
        version_after=recovery_result.version_after,
        details=recovery_result.details,
        executed_at=datetime.utcnow(),
    )
    db.add(event)
    db.commit()
    db.refresh(event)

    log_audit_event(
        db=db,
        action="EVIDENCE_KEY_BREAK_GLASS_RECOVERY",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        details=(
            f"ticket={payload.ticket_reference}; status={event.status}; "
            f"key_before={recovery_result.key_id_before}; key_after={recovery_result.key_id_after}; "
            f"reason={payload.reason}"
        ),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return BreakGlassKeyRecoveryResponse(
        event_id=event.id,
        evidence_id=evidence_id,
        status=event.status,
        recovery_performed=recovery_result.recovery_performed,
        key_id_before=recovery_result.key_id_before,
        key_id_after=recovery_result.key_id_after,
        version_before=recovery_result.version_before,
        version_after=recovery_result.version_after,
        executed_at=event.executed_at or event.created_at,
        details=recovery_result.details,
    )

@router.post("/{evidence_id}/archive", response_model=LifecycleStatusResponse, status_code=status.HTTP_200_OK)
async def archive_evidence_endpoint(
    evidence_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    Archive evidence - ADMIN ONLY
    
    Archives evidence, making it read-only. Archived evidence:
    - Cannot be modified
    - Can still be viewed and verified
    - Can be placed on legal hold
    - Can only be archived from ACTIVE state
    
    Process:
    1. Validate evidence is ACTIVE
    2. Set status to ARCHIVED
    3. Update status_updated_at timestamp
    4. Create custody log (ARCHIVE action)
    5. Create audit log (EVIDENCE_ARCHIVED)
    
    Security:
    - Admin-only operation
    - Validates current state
    - Full audit trail
    - State transition logged in custody chain
    """
    
    # Verify admin role (double-check)
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators can archive evidence"
        )
    
    # Archive evidence
    result = archive_evidence(db, evidence_id, current_user.id)
    
    # Create audit log
    log_audit_event(
        db=db,
        action="EVIDENCE_ARCHIVED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )
    
    return result

@router.post("/{evidence_id}/legal-hold", response_model=LifecycleStatusResponse, status_code=status.HTTP_200_OK)
async def apply_legal_hold_endpoint(
    evidence_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    Apply legal hold to evidence - ADMIN ONLY
    
    Places evidence on legal hold, preventing deletion:
    - Deletion is FORBIDDEN while on legal hold
    - Evidence becomes read-only
    - Overrides retention policies
    - Can be applied to ACTIVE or ARCHIVED evidence
    - Cannot be applied to DELETED evidence
    
    Process:
    1. Validate evidence is not DELETED
    2. Set status to LEGAL_HOLD
    3. Update status_updated_at timestamp
    4. Create custody log (LEGAL_HOLD action)
    5. Create audit log (LEGAL_HOLD_APPLIED)
    
    Security:
    - Admin-only operation
    - Prevents premature destruction
    - Full audit trail
    - Critical for legal compliance
    """
    
    # Verify admin role (double-check)
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators can apply legal hold"
        )
    
    # Apply legal hold
    result = apply_legal_hold(db, evidence_id, current_user.id)
    
    # Create audit log
    log_audit_event(
        db=db,
        action="LEGAL_HOLD_APPLIED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )
    
    return result

@router.post("/{evidence_id}/legal-hold/remove", response_model=LifecycleStatusResponse, status_code=status.HTTP_200_OK)
async def remove_legal_hold_endpoint(
    evidence_id: UUID,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    Remove legal hold from evidence - ADMIN ONLY
    
    Removes legal hold, returning evidence to ACTIVE state:
    - Evidence can now be deleted if needed
    - Returns to ACTIVE (not ARCHIVED)
    - Can only be removed from LEGAL_HOLD state
    
    Process:
    1. Validate evidence is in LEGAL_HOLD
    2. Set status to ACTIVE
    3. Update status_updated_at timestamp
    4. Create custody log (LEGAL_HOLD_REMOVED action)
    5. Create audit log (LEGAL_HOLD_REMOVED)
    
    Security:
    - Admin-only operation
    - Validates current state
    - Full audit trail
    - Documented state transition
    """
    
    # Verify admin role (double-check)
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators can remove legal hold"
        )
    
    # Phase 10: Require fresh authentication (zero trust)
    require_fresh_authentication(db, current_user.id, max_age_minutes=5)
    
    # Phase 10: Validate context (generates alerts but doesn't block)
    validate_context(db, current_user.id, "LEGAL_HOLD_REMOVAL", request)
    
    # Remove legal hold
    result = remove_legal_hold(db, evidence_id, current_user.id)
    
    # Create audit log
    log_audit_event(
        db=db,
        action="LEGAL_HOLD_REMOVED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None
    )
    
    return result

@router.post("/{evidence_id}/delete", response_model=LifecycleStatusResponse, status_code=status.HTTP_200_OK)
async def delete_evidence_endpoint(
    evidence_id: UUID,
    confirm: bool = False,
    reason: Optional[str] = None,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin)
):
    """
    Securely delete evidence - ADMIN ONLY - IRREVERSIBLE
    
    ⚠️ CRITICAL OPERATION - IRREVERSIBLE ⚠️
    
    Securely deletes evidence by:
    1. Validating no legal hold (HTTP 409 if active)
    2. Physically deleting encrypted file from storage
    3. Setting status to DELETED
    4. Preserving metadata and logs (soft delete)
    5. Creating DELETED custody event
    
    Requirements:
    - Admin role required
    - confirm=true query parameter required (safety check)
    - reason (optional but recommended for audit trail)
    - Evidence MUST NOT be on legal hold
    
    What is deleted:
    - Physical encrypted file from storage
    
    What is preserved:
    - Database record (metadata)
    - All audit logs
    - All custody logs
    - Hash values
    
    Process:
    1. Validate confirm=true
    2. Validate evidence not on LEGAL_HOLD (409 if true)
    3. Physically delete file from storage via os.remove()
    4. Set status to DELETED
    5. Update status_updated_at timestamp
    6. Create custody log (DELETED action)
    7. Create audit log (EVIDENCE_DELETED)
    
    Security:
    - Admin-only operation
    - Requires explicit confirmation
    - Legal hold enforcement
    - Full audit trail
    - Irreversible by design
    
    Compliance:
    - Meets GDPR "right to erasure"
    - Maintains audit trail for litigation hold
    - Forensically sound (metadata preserved)
    """
    
    # Verify admin role (double-check)
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators can delete evidence"
        )
    
    # Require explicit confirmation
    if not confirm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Evidence deletion requires explicit confirmation (set confirm=true)"
        )
    
    # Phase 10: Require fresh authentication (zero trust)
    # This is a CRITICAL operation - require auth within 5 minutes
    require_fresh_authentication(db, current_user.id, max_age_minutes=5)
    
    # Phase 10: Validate context (generates alerts but doesn't block)
    validate_context(db, current_user.id, "EVIDENCE_DELETION", request)
    
    # Phase 10: Update risk score after sensitive action
    update_risk_score(db, current_user.id)
    
    # Securely delete evidence
    result = secure_delete_evidence(db, evidence_id, current_user.id, deletion_reason=reason)
    evidence = result["evidence"]
    proof = result["proof"]

    return LifecycleStatusResponse(
        evidence_id=evidence.id,
        status=evidence.status,
        status_updated_at=evidence.status_updated_at,
        message=(
            "Evidence securely deleted with cryptographic key-destruction proof "
            f"{proof.proof_hash[:12]}..."
        ),
        retention_until=evidence.retention_until,
        approvals_required=result["approvals_required"],
        approvals_collected=result["approvals_collected"],
    )


@router.get("/{evidence_id}/deletion-approvals/status", response_model=DeletionApprovalStatusResponse, status_code=status.HTTP_200_OK)
async def get_deletion_approvals_status_endpoint(
    evidence_id: UUID,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Get current multi-approval deletion status for evidence."""

    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators can view deletion approval status"
        )

    status_payload = get_deletion_approval_status(db, evidence_id)
    return DeletionApprovalStatusResponse(**status_payload)


@router.post("/{evidence_id}/deletion-approvals", response_model=DeletionApprovalResponse, status_code=status.HTTP_201_CREATED)
async def approve_evidence_deletion_endpoint(
    evidence_id: UUID,
    payload: DeletionApprovalRequest,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Submit one admin approval toward irreversible evidence deletion."""

    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators can approve evidence deletion"
        )

    require_fresh_authentication(db, current_user.id, max_age_minutes=5)
    validate_context(db, current_user.id, "EVIDENCE_DELETION_APPROVAL", request)

    approval, status_payload = create_deletion_approval(
        db=db,
        evidence_id=evidence_id,
        admin_id=current_user.id,
        reason=payload.reason,
    )

    log_audit_event(
        db=db,
        action="EVIDENCE_DELETION_APPROVAL_SUBMITTED",
        user_id=current_user.id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        details=(
            f"reason={payload.reason or ''}; "
            f"approvals={status_payload['approvals_collected']}/{status_payload['approvals_required']}"
        ),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return DeletionApprovalResponse(
        id=approval.id,
        evidence_id=approval.evidence_id,
        approved_by=approval.approved_by,
        approved_at=approval.approved_at,
        reason=approval.reason,
        approvals_required=status_payload["approvals_required"],
        approvals_collected=status_payload["approvals_collected"],
    )


@router.get("/{evidence_id}/key-destruction-proof", response_model=KeyDestructionProofResponse, status_code=status.HTTP_200_OK)
async def get_key_destruction_proof_endpoint(
    evidence_id: UUID,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Retrieve cryptographic evidence key-destruction proof for deleted evidence."""

    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators can access key-destruction proof"
        )

    proof = get_latest_key_destruction_proof(db, evidence_id)
    if not proof:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Key-destruction proof not found for this evidence"
        )

    return KeyDestructionProofResponse(
        evidence_id=proof.evidence_id,
        destroyed_by=proof.destroyed_by,
        destroyed_at=proof.destroyed_at,
        proof_hash=proof.proof_hash,
        wrapping_key_id=proof.wrapping_key_id,
        key_version=proof.key_version,
        details=proof.details,
    )


@router.post("/lifecycle/retention/enforce", response_model=RetentionEnforcementResponse, status_code=status.HTTP_200_OK)
async def enforce_retention_policy_endpoint(
    dry_run: bool = True,
    request: Request = None,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(require_admin),
):
    """Run lifecycle retention enforcement to auto-archive due evidence."""

    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators can enforce retention policy"
        )

    result = enforce_retention_policy(
        db=db,
        actor_id=current_user.id,
        dry_run=dry_run,
        triggered_by="MANUAL_API",
    )

    log_audit_event(
        db=db,
        action="RETENTION_POLICY_ENFORCEMENT_REQUESTED",
        user_id=current_user.id,
        resource_type="LIFECYCLE",
        resource_id=str(result["run_id"]),
        details=(
            f"dry_run={dry_run}; total_due={result['total_due']}; "
            f"archived={result['archived_count']}"
        ),
        ip_address=get_client_ip(request) if request else None,
        user_agent=get_user_agent(request) if request else None,
    )

    return RetentionEnforcementResponse(**result)
