"""Chain of custody service with cryptographic hash chaining"""
import hashlib
from datetime import datetime
from uuid import UUID
from typing import Optional
from sqlalchemy.orm import Session
from app.db.models import CustodyLog, CustodyTransfer, Evidence
from app.services.custody_signing import (
    get_signing_key_id,
    sign_custody_event,
    verify_custody_event_signature,
)

def compute_custody_hash(prev_hash: str, evidence_id: UUID, action: str, 
                         performed_by: UUID, timestamp: datetime) -> str:
    """
    Compute SHA-256 hash for custody log entry
    
    Formula: SHA-256(prev_hash + evidence_id + action + performed_by + timestamp)
    This creates a tamper-evident chain for each evidence item
    """
    hash_input = f"{prev_hash or ''}{evidence_id}{action}{performed_by}{timestamp.isoformat()}"
    return hashlib.sha256(hash_input.encode()).hexdigest()

def log_custody_event(
    db: Session,
    evidence_id: UUID,
    action: str,
    performed_by: UUID
) -> CustodyLog:
    """
    Create a new custody log entry with hash chaining
    
    Args:
        db: Database session
        evidence_id: UUID of the evidence
        action: One of UPLOAD, VIEW, TRANSFER, VERIFY
        performed_by: UUID of the user performing the action
    
    Returns:
        CustodyLog: The created custody log entry
    
    Security:
        - Append-only (no updates or deletes)
        - Hash chain per evidence item
        - Tamper detection via hash verification
    """
    
    # Fetch the latest custody log entry FOR THIS EVIDENCE to get prev_hash
    latest_log = db.query(CustodyLog)\
        .filter(CustodyLog.evidence_id == evidence_id)\
        .order_by(CustodyLog.timestamp.desc())\
        .first()
    
    prev_hash = latest_log.curr_hash if latest_log else None
    
    # Create timestamp
    timestamp = datetime.utcnow()
    
    # Compute current hash
    curr_hash = compute_custody_hash(prev_hash, evidence_id, action, performed_by, timestamp)
    signature = sign_custody_event(prev_hash, evidence_id, action, performed_by, timestamp, curr_hash)
    
    # Create custody log entry
    custody_log = CustodyLog(
        evidence_id=evidence_id,
        action=action,
        performed_by=performed_by,
        timestamp=timestamp,
        prev_hash=prev_hash,
        curr_hash=curr_hash,
        signature=signature,
        signature_key_id=get_signing_key_id(),
    )
    
    db.add(custody_log)
    db.commit()
    db.refresh(custody_log)
    
    return custody_log

def verify_custody_chain(db: Session, evidence_id: UUID) -> bool:
    """
    Verify the integrity of the custody chain for an evidence item
    
    Args:
        db: Database session
        evidence_id: UUID of the evidence
    
    Returns:
        bool: True if chain is valid, False if tampered
    """
    # Fetch all custody logs for this evidence in chronological order
    custody_logs = db.query(CustodyLog)\
        .filter(CustodyLog.evidence_id == evidence_id)\
        .order_by(CustodyLog.timestamp.asc())\
        .all()
    
    if not custody_logs:
        return True  # No logs yet, chain is valid
    
    prev_hash = None
    for log in custody_logs:
        # Recompute hash
        expected_hash = compute_custody_hash(
            prev_hash,
            log.evidence_id,
            log.action,
            log.performed_by,
            log.timestamp
        )
        
        # Check if stored hash matches computed hash
        if log.curr_hash != expected_hash:
            return False  # Tampering detected!

        # Verify digital signature
        if not log.signature:
            return False  # Missing signature indicates non-compliant/legacy record
        if not verify_custody_event_signature(
            prev_hash=prev_hash,
            evidence_id=log.evidence_id,
            action=log.action,
            performed_by=log.performed_by,
            timestamp=log.timestamp,
            curr_hash=log.curr_hash,
            signature_b64=log.signature,
        ):
            return False
        
        # Check if prev_hash matches
        if log.prev_hash != prev_hash:
            return False  # Chain broken!
        
        prev_hash = log.curr_hash
    
    return True  # Chain is valid


def request_custody_transfer(
    db: Session,
    evidence_id: UUID,
    requested_by: UUID,
    requested_to: UUID,
    reason: Optional[str] = None,
) -> CustodyTransfer:
    """Create an explicit custody transfer request in PENDING state."""

    existing_pending = db.query(CustodyTransfer).filter(
        CustodyTransfer.evidence_id == evidence_id,
        CustodyTransfer.status == "PENDING",
    ).first()
    if existing_pending:
        raise ValueError("A custody transfer request is already pending for this evidence")

    transfer = CustodyTransfer(
        evidence_id=evidence_id,
        requested_by=requested_by,
        requested_to=requested_to,
        status="PENDING",
        reason=reason,
        requested_at=datetime.utcnow(),
    )
    db.add(transfer)
    db.commit()
    db.refresh(transfer)

    log_custody_event(
        db=db,
        evidence_id=evidence_id,
        action="TRANSFER_REQUESTED",
        performed_by=requested_by,
    )

    return transfer


def respond_to_custody_transfer(
    db: Session,
    transfer: CustodyTransfer,
    responder_id: UUID,
    accept: bool,
    response_notes: Optional[str] = None,
) -> CustodyTransfer:
    """Accept or reject a custody transfer request."""

    if transfer.status != "PENDING":
        raise ValueError("Only pending transfer requests can be acted on")

    transfer.status = "ACCEPTED" if accept else "REJECTED"
    transfer.responded_at = datetime.utcnow()
    transfer.responded_by = responder_id
    transfer.response_notes = response_notes

    if accept:
        evidence = db.query(Evidence).filter(Evidence.id == transfer.evidence_id).first()
        if not evidence:
            raise ValueError("Evidence associated with transfer was not found")
        evidence.uploaded_by = transfer.requested_to

    db.commit()
    db.refresh(transfer)

    log_custody_event(
        db=db,
        evidence_id=transfer.evidence_id,
        action="TRANSFER_ACCEPTED" if accept else "TRANSFER_REJECTED",
        performed_by=responder_id,
    )

    return transfer
