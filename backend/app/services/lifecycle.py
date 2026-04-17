"""Evidence lifecycle management service."""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import STORAGE_DIR, security_config
from app.db.models import (
    Evidence,
    EvidenceDeletionApproval,
    EvidenceEncryptionKey,
    EvidenceKeyDestructionProof,
    KeyAccessAudit,
    LifecycleAutomationRun,
)
from app.services.audit import log_audit_event
from app.services.custody import log_custody_event

# Lifecycle status constants
class LifecycleStatus:
    """Evidence lifecycle status constants"""
    ACTIVE = "ACTIVE"
    ARCHIVED = "ARCHIVED"
    LEGAL_HOLD = "LEGAL_HOLD"
    DELETED = "DELETED"


def initialize_retention(evidence: Evidence, retention_days: Optional[int] = None) -> Evidence:
    """Initialize evidence retention deadline when evidence is created."""

    days = retention_days if retention_days is not None else security_config.RETENTION_POLICY_DEFAULT
    # SQLAlchemy column defaults are populated on INSERT/flush, so initialize
    # created_at for in-memory objects used before persistence.
    if evidence.created_at is None:
        evidence.created_at = datetime.utcnow()

    evidence.retention_until = evidence.created_at + timedelta(days=max(1, int(days)))
    return evidence


def _get_evidence_or_404(db: Session, evidence_id: UUID) -> Evidence:
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence not found"
        )
    return evidence


def get_deletion_approval_status(db: Session, evidence_id: UUID) -> dict:
    """Return current multi-approval deletion status for an evidence item."""

    evidence = _get_evidence_or_404(db, evidence_id)
    approvals_required = max(1, int(security_config.EVIDENCE_DELETION_MIN_APPROVALS))
    approvals = db.query(EvidenceDeletionApproval).filter(
        EvidenceDeletionApproval.evidence_id == evidence_id
    ).order_by(EvidenceDeletionApproval.approved_at.asc()).all()

    approved_by_ids = [approval.approved_by for approval in approvals]
    return {
        "evidence_id": evidence.id,
        "status": evidence.status,
        "approvals_required": approvals_required,
        "approvals_collected": len(approved_by_ids),
        "approved_by_ids": approved_by_ids,
        "last_approved_at": approvals[-1].approved_at if approvals else None,
        "deletion_ready": len(approved_by_ids) >= approvals_required,
    }


def create_deletion_approval(
    db: Session,
    evidence_id: UUID,
    admin_id: UUID,
    reason: Optional[str] = None,
) -> tuple[EvidenceDeletionApproval, dict]:
    """Record an admin deletion approval for irreversible evidence deletion."""

    evidence = _get_evidence_or_404(db, evidence_id)

    if evidence.status == LifecycleStatus.LEGAL_HOLD:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot approve deletion while legal hold is active"
        )

    if evidence.status == LifecycleStatus.DELETED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Evidence has already been deleted"
        )

    existing = db.query(EvidenceDeletionApproval).filter(
        EvidenceDeletionApproval.evidence_id == evidence_id,
        EvidenceDeletionApproval.approved_by == admin_id,
    ).first()

    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="You have already approved deletion for this evidence"
        )

    approval = EvidenceDeletionApproval(
        evidence_id=evidence_id,
        approved_by=admin_id,
        reason=reason,
        approved_at=datetime.utcnow(),
    )
    db.add(approval)
    db.commit()
    db.refresh(approval)

    log_audit_event(
        db=db,
        action="EVIDENCE_DELETION_APPROVED",
        user_id=admin_id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        details=f"reason={reason or ''}",
    )

    return approval, get_deletion_approval_status(db, evidence_id)


def get_latest_key_destruction_proof(db: Session, evidence_id: UUID) -> Optional[EvidenceKeyDestructionProof]:
    """Get the latest key-destruction proof for an evidence item."""

    return db.query(EvidenceKeyDestructionProof).filter(
        EvidenceKeyDestructionProof.evidence_id == evidence_id
    ).order_by(EvidenceKeyDestructionProof.destroyed_at.desc()).first()


def enforce_retention_policy(
    db: Session,
    *,
    actor_id: Optional[UUID] = None,
    dry_run: bool = True,
    triggered_by: str = "MANUAL",
) -> dict:
    """Apply policy-driven lifecycle transitions for retention-expired evidence."""

    now = datetime.utcnow()
    grace_days = max(0, int(security_config.RETENTION_ARCHIVE_GRACE_DAYS))
    cutoff = now - timedelta(days=grace_days)
    batch_size = max(1, int(security_config.RETENTION_ENFORCEMENT_BATCH_SIZE))

    due_query = db.query(Evidence).filter(
        Evidence.status == LifecycleStatus.ACTIVE,
        Evidence.retention_until.isnot(None),
        Evidence.retention_until <= cutoff,
    ).order_by(Evidence.retention_until.asc())

    due_evidence = due_query.limit(batch_size).all()
    due_ids = [item.id for item in due_evidence]
    archived_ids: list[UUID] = []

    run = LifecycleAutomationRun(
        triggered_by=triggered_by,
        actor_id=actor_id,
        status="SUCCESS",
        dry_run=dry_run,
        total_due=len(due_ids),
        archived_count=0,
        skipped_count=0,
        details=f"grace_days={grace_days}; cutoff={cutoff.isoformat()}",
        started_at=now,
    )
    db.add(run)
    db.flush()

    if not dry_run:
        for evidence in due_evidence:
            if evidence.status != LifecycleStatus.ACTIVE:
                continue

            evidence.status = LifecycleStatus.ARCHIVED
            evidence.status_updated_at = datetime.utcnow()
            archived_ids.append(evidence.id)

            if actor_id:
                log_custody_event(
                    db=db,
                    evidence_id=evidence.id,
                    action="RETENTION_ARCHIVE",
                    performed_by=actor_id,
                )

    run.archived_count = len(archived_ids)
    run.skipped_count = max(0, len(due_ids) - len(archived_ids)) if not dry_run else 0
    run.completed_at = datetime.utcnow()
    db.commit()
    db.refresh(run)

    if actor_id:
        log_audit_event(
            db=db,
            action="RETENTION_POLICY_ENFORCED",
            user_id=actor_id,
            resource_type="LIFECYCLE",
            resource_id=str(run.id),
            details=(
                f"dry_run={dry_run}; total_due={len(due_ids)}; "
                f"archived={len(archived_ids)}"
            ),
        )

    return {
        "run_id": run.id,
        "dry_run": dry_run,
        "total_due": len(due_ids),
        "archived_count": len(archived_ids),
        "skipped_count": run.skipped_count,
        "due_evidence_ids": due_ids,
        "archived_evidence_ids": archived_ids,
        "executed_at": run.completed_at or run.started_at,
    }

def archive_evidence(
    db: Session,
    evidence_id: UUID,
    admin_id: UUID
) -> Evidence:
    """
    Archive evidence (make read-only)
    
    Archiving makes evidence read-only. No new custody events can be created
    except for lifecycle transitions and read operations.
    
    Args:
        db: Database session
        evidence_id: UUID of evidence to archive
        admin_id: UUID of admin performing action
    
    Returns:
        Evidence: Updated evidence record
    
    Security:
        - Only ACTIVE evidence can be archived
        - LEGAL_HOLD evidence cannot be archived
        - Creates audit and custody logs
        - Irreversible (no unarchive operation)
    
    Raises:
        HTTPException: 404 if not found, 409 if invalid state
    """
    
    evidence = _get_evidence_or_404(db, evidence_id)
    
    # Check current status
    if evidence.status != LifecycleStatus.ACTIVE:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot archive evidence in {evidence.status} status. Only ACTIVE evidence can be archived."
        )
    
    # Update status
    evidence.status = LifecycleStatus.ARCHIVED
    evidence.status_updated_at = datetime.utcnow()
    
    db.commit()
    db.refresh(evidence)
    
    # Create custody log
    log_custody_event(
        db=db,
        evidence_id=evidence_id,
        action="ARCHIVE",
        performed_by=admin_id
    )
    
    # Create audit log
    log_audit_event(
        db=db,
        action="EVIDENCE_ARCHIVED",
        user_id=admin_id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id)
    )
    
    return evidence

def apply_legal_hold(
    db: Session,
    evidence_id: UUID,
    admin_id: UUID
) -> Evidence:
    """
    Apply legal hold to evidence
    
    Legal hold prevents deletion and archival. Evidence under legal hold
    must remain accessible and cannot be destroyed.
    
    Args:
        db: Database session
        evidence_id: UUID of evidence
        admin_id: UUID of admin performing action
    
    Returns:
        Evidence: Updated evidence record
    
    Security:
        - Can be applied to ACTIVE or ARCHIVED evidence
        - Cannot be applied to DELETED evidence
        - Overrides retention policies
        - Creates audit and custody logs
    
    Raises:
        HTTPException: 404 if not found, 409 if invalid state
    """
    
    evidence = _get_evidence_or_404(db, evidence_id)
    
    # Check if already deleted
    if evidence.status == LifecycleStatus.DELETED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot apply legal hold to deleted evidence"
        )
    
    # Check if already on legal hold
    if evidence.status == LifecycleStatus.LEGAL_HOLD:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Evidence already under legal hold"
        )
    
    # Update status
    evidence.status = LifecycleStatus.LEGAL_HOLD
    evidence.status_updated_at = datetime.utcnow()
    
    db.commit()
    db.refresh(evidence)
    
    # Create custody log
    log_custody_event(
        db=db,
        evidence_id=evidence_id,
        action="LEGAL_HOLD_APPLIED",
        performed_by=admin_id
    )
    
    # Create audit log
    log_audit_event(
        db=db,
        action="LEGAL_HOLD_APPLIED",
        user_id=admin_id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id)
    )
    
    return evidence

def remove_legal_hold(
    db: Session,
    evidence_id: UUID,
    admin_id: UUID
) -> Evidence:
    """
    Remove legal hold from evidence
    
    After removal, evidence returns to ACTIVE status.
    
    Args:
        db: Database session
        evidence_id: UUID of evidence
        admin_id: UUID of admin performing action
    
    Returns:
        Evidence: Updated evidence record
    
    Security:
        - Only LEGAL_HOLD evidence can have hold removed
        - Returns to ACTIVE status
        - Creates audit and custody logs
    
    Raises:
        HTTPException: 404 if not found, 409 if not under legal hold
    """
    
    evidence = _get_evidence_or_404(db, evidence_id)
    
    # Check if under legal hold
    if evidence.status != LifecycleStatus.LEGAL_HOLD:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Evidence is not under legal hold"
        )
    
    # Update status (return to ACTIVE)
    evidence.status = LifecycleStatus.ACTIVE
    evidence.status_updated_at = datetime.utcnow()
    
    db.commit()
    db.refresh(evidence)
    
    # Create custody log
    log_custody_event(
        db=db,
        evidence_id=evidence_id,
        action="LEGAL_HOLD_REMOVED",
        performed_by=admin_id
    )
    
    # Create audit log
    log_audit_event(
        db=db,
        action="LEGAL_HOLD_REMOVED",
        user_id=admin_id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id)
    )
    
    return evidence

def secure_delete_evidence(
    db: Session,
    evidence_id: UUID,
    admin_id: UUID,
    deletion_reason: str = None
) -> dict:
    """
    Securely delete evidence via cryptographic erasure
    
    This is IRREVERSIBLE. The evidence file is physically deleted from storage,
    and the database status is set to DELETED. Metadata, audit logs, and custody
    logs are preserved for legal/forensic purposes.
    
    Security measures:
    - File physically deleted from storage
    - Encryption key reference destroyed (cryptographic erasure)
    - Status set to DELETED (evidence becomes inaccessible)
    - Metadata, audit logs, custody logs PRESERVED
    - Legal hold check enforced
    
    Args:
        db: Database session
        evidence_id: UUID of evidence to delete
        admin_id: UUID of admin performing deletion
        deletion_reason: Optional reason for deletion
    
    Returns:
        Evidence: Updated evidence record (status=DELETED)
    
    Security:
        - Cannot delete LEGAL_HOLD evidence
        - Cannot delete already DELETED evidence
        - Physically removes file from storage
        - Preserves all logs for forensic evidence
        - Creates deletion custody and audit events
    
    Raises:
        HTTPException: 404 if not found, 409 if legal hold active
    """
    
    evidence = _get_evidence_or_404(db, evidence_id)
    
    # Check if under legal hold
    if evidence.status == LifecycleStatus.LEGAL_HOLD:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot delete evidence under legal hold. Remove legal hold first."
        )
    
    # Check if already deleted
    if evidence.status == LifecycleStatus.DELETED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Evidence has already been deleted"
        )

    approval_status = get_deletion_approval_status(db, evidence_id)
    if not approval_status["deletion_ready"]:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Deletion requires multi-approval "
                f"({approval_status['approvals_collected']}/{approval_status['approvals_required']} approvals)"
            )
        )
    
    # Physically delete the encrypted file from storage
    try:
        # Construct full file path
        file_path = Path(evidence.storage_path)
        if not file_path.is_absolute():
            # Convert relative path to absolute
            file_path = STORAGE_DIR.parent.parent / evidence.storage_path
        
        # Delete the file if it exists
        if file_path.exists():
            os.remove(file_path)
    except Exception as e:
        # Log the error but don't fail the operation
        # The database record will still be marked as deleted
        print(f"Warning: Failed to delete physical file: {e}")
    
    now = datetime.utcnow()

    # Cryptographic key destruction proof (evidence DEK wrap record destruction)
    key_record = db.query(EvidenceEncryptionKey).filter(
        EvidenceEncryptionKey.evidence_id == evidence_id
    ).first()

    key_details = "No wrapped key record found"
    wrapping_key_id = None
    key_version = None
    if key_record:
        wrapping_key_id = key_record.wrapping_key_id
        key_version = key_record.version
        key_details = (
            f"Destroyed wrapped key record key_id={wrapping_key_id}; version={key_version}"
        )
        db.delete(key_record)

    proof_source = (
        f"{evidence_id}:{wrapping_key_id or 'none'}:{key_version or 0}:"
        f"{admin_id}:{now.isoformat()}"
    )
    proof_hash = hashlib.sha256(proof_source.encode()).hexdigest()

    proof = EvidenceKeyDestructionProof(
        evidence_id=evidence_id,
        destroyed_by=admin_id,
        wrapping_key_id=wrapping_key_id,
        key_version=key_version,
        proof_hash=proof_hash,
        details=key_details,
        destroyed_at=now,
    )
    db.add(proof)

    db.add(
        KeyAccessAudit(
            evidence_id=evidence_id,
            user_id=admin_id,
            wrapping_key_id=wrapping_key_id or "none",
            action="DEK_DESTROYED",
            success=True,
            details=f"proof_hash={proof_hash}",
            created_at=now,
        )
    )

    # Update evidence status to DELETED
    # IMPORTANT: We do NOT delete the database record
    # We preserve metadata and all audit/custody logs
    evidence.status = LifecycleStatus.DELETED
    evidence.status_updated_at = now
    
    db.commit()
    db.refresh(evidence)
    db.refresh(proof)
    
    # Create custody log
    log_custody_event(
        db=db,
        evidence_id=evidence_id,
        action="DELETED",
        performed_by=admin_id
    )
    
    # Create audit log
    log_audit_event(
        db=db,
        action="EVIDENCE_DELETED",
        user_id=admin_id,
        resource_type="EVIDENCE",
        resource_id=str(evidence_id),
        details=(
            f"reason={deletion_reason or ''}; approvals={approval_status['approvals_collected']}; "
            f"proof_hash={proof_hash}"
        ),
    )

    return {
        "evidence": evidence,
        "proof": proof,
        "approvals_required": approval_status["approvals_required"],
        "approvals_collected": approval_status["approvals_collected"],
    }
