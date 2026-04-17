"""Evidence integrity verification service"""
from uuid import UUID
from sqlalchemy.orm import Session
from typing import Dict, Optional, List, Any
from datetime import datetime, timedelta
from app.db.models import Evidence, CaseEvidence, AuditLog
from app.services.crypto import compute_sha256, compute_hash_for_algorithm_id, decrypt_file
from app.services.kms import get_kms_provider
from app.services.storage import read_encrypted_file
from app.services.key_management import resolve_evidence_data_key
from app.services.hash_migration import get_stored_evidence_hash
from app.core.config import MASTER_ENCRYPTION_KEY, security_config

class IntegrityStatus:
    """Integrity verification status codes"""
    VALID = "VALID"
    COMPROMISED = "COMPROMISED"
    FILE_MISSING = "FILE_MISSING"
    DECRYPTION_FAILED = "DECRYPTION_FAILED"


class SecondaryHashStatus:
    """Secondary (migration) hash verification status codes."""

    VALID = "VALID"
    COMPROMISED = "COMPROMISED"
    NOT_ENROLLED = "NOT_ENROLLED"


INTEGRITY_VERIFICATION_PROFILES = {
    "STANDARD": {
        "description": "Balanced full verification for day-to-day operations",
        "max_items": 500,
        "evidence_classes": ["DOCUMENT", "IMAGE", "VIDEO", "ARCHIVE", "TEXT", "OTHER"],
    },
    "CASE_TRIAGE": {
        "description": "Faster triage-focused checks with lower batch size",
        "max_items": 100,
        "evidence_classes": ["DOCUMENT", "TEXT", "IMAGE", "OTHER"],
    },
    "FORENSIC_STRICT": {
        "description": "High-assurance verification profile for legal escalation",
        "max_items": 2000,
        "evidence_classes": ["DOCUMENT", "IMAGE", "VIDEO", "ARCHIVE", "TEXT", "OTHER"],
    },
}


def classify_evidence_class(file_type: str) -> str:
    if file_type.startswith("image/"):
        return "IMAGE"
    if file_type.startswith("video/"):
        return "VIDEO"
    if file_type.startswith("text/"):
        return "TEXT"
    if file_type in {
        "application/pdf",
        "application/msword",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    }:
        return "DOCUMENT"
    if file_type in {"application/zip", "application/x-rar-compressed"}:
        return "ARCHIVE"
    return "OTHER"


def get_integrity_profiles() -> Dict[str, Dict[str, Any]]:
    return INTEGRITY_VERIFICATION_PROFILES


def select_evidence_for_bulk_verification(
    db: Session,
    profile_name: str,
    case_id: Optional[UUID] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    max_items_override: Optional[int] = None,
) -> List[Evidence]:
    profile_key = profile_name.upper()
    if profile_key not in INTEGRITY_VERIFICATION_PROFILES:
        raise ValueError(f"Unknown integrity verification profile: {profile_name}")

    profile = INTEGRITY_VERIFICATION_PROFILES[profile_key]
    allowed_classes = set(profile["evidence_classes"])
    max_items = max_items_override or profile["max_items"]

    query = db.query(Evidence)

    if case_id:
        evidence_ids = db.query(CaseEvidence.evidence_id).filter(CaseEvidence.case_id == case_id).all()
        scoped_ids = [row[0] for row in evidence_ids]
        if not scoped_ids:
            return []
        query = query.filter(Evidence.id.in_(scoped_ids))

    if start_time:
        query = query.filter(Evidence.created_at >= start_time)
    if end_time:
        query = query.filter(Evidence.created_at <= end_time)

    candidates = query.order_by(Evidence.created_at.desc()).all()
    filtered = [e for e in candidates if classify_evidence_class(e.file_type) in allowed_classes]

    return filtered[:max_items]


def _extract_integrity_status(details: Optional[str]) -> str:
    if not details:
        return "UNKNOWN"

    token = "status="
    start = details.find(token)
    if start == -1:
        return "UNKNOWN"

    remainder = details[start + len(token):]
    status = remainder.split(";", 1)[0].strip().upper()
    if status in {
        IntegrityStatus.VALID,
        IntegrityStatus.COMPROMISED,
        IntegrityStatus.FILE_MISSING,
        IntegrityStatus.DECRYPTION_FAILED,
    }:
        return status

    return "UNKNOWN"


def get_integrity_trends(
    db: Session,
    days: int = 30,
    case_id: Optional[UUID] = None,
) -> Dict[str, Any]:
    if days < 1:
        raise ValueError("days must be at least 1")

    start_time = datetime.utcnow() - timedelta(days=days)
    query = db.query(AuditLog).filter(
        AuditLog.action == "EVIDENCE_VERIFIED",
        AuditLog.timestamp >= start_time,
    )

    if case_id:
        evidence_ids = db.query(CaseEvidence.evidence_id).filter(CaseEvidence.case_id == case_id).all()
        scoped_ids = [str(row[0]) for row in evidence_ids]
        if not scoped_ids:
            return {"points": [], "summary": {"total": 0}}
        query = query.filter(AuditLog.resource_id.in_(scoped_ids))

    audits = query.order_by(AuditLog.timestamp.asc()).all()
    by_day: Dict[str, Dict[str, int]] = {}

    for audit in audits:
        day_key = audit.timestamp.date().isoformat()
        if day_key not in by_day:
            by_day[day_key] = {
                "total": 0,
                "valid": 0,
                "compromised": 0,
                "file_missing": 0,
                "decryption_failed": 0,
                "unknown": 0,
            }

        bucket = by_day[day_key]
        bucket["total"] += 1

        status_value = _extract_integrity_status(audit.details)
        if status_value == IntegrityStatus.VALID:
            bucket["valid"] += 1
        elif status_value == IntegrityStatus.COMPROMISED:
            bucket["compromised"] += 1
        elif status_value == IntegrityStatus.FILE_MISSING:
            bucket["file_missing"] += 1
        elif status_value == IntegrityStatus.DECRYPTION_FAILED:
            bucket["decryption_failed"] += 1
        else:
            bucket["unknown"] += 1

    ordered_days = sorted(by_day.keys())
    points = [
        {
            "day": day,
            **by_day[day],
        }
        for day in ordered_days
    ]

    summary = {
        "total": sum(point["total"] for point in points),
        "valid": sum(point["valid"] for point in points),
        "compromised": sum(point["compromised"] for point in points),
        "file_missing": sum(point["file_missing"] for point in points),
        "decryption_failed": sum(point["decryption_failed"] for point in points),
        "unknown": sum(point["unknown"] for point in points),
    }

    return {"points": points, "summary": summary}

def verify_evidence_integrity(db: Session, evidence_id: UUID, verifier_user_id: Optional[UUID] = None) -> Dict:
    """
    Verify the integrity of evidence by comparing stored hash with computed hash
    
    Process:
    1. Fetch evidence record from database
    2. Read encrypted file from storage
    3. Decrypt file in memory (no plaintext written to disk)
    4. Recompute SHA-256 hash of decrypted content
    5. Compare with original stored hash
    
    Args:
        db: Database session
        evidence_id: UUID of the evidence to verify
    
    Returns:
        Dict with:
        - evidence_id: UUID
        - original_hash: Stored SHA-256 hash
        - computed_hash: Freshly computed SHA-256 hash
        - integrity_status: VALID, COMPROMISED, FILE_MISSING, or DECRYPTION_FAILED
        - verification_timestamp: UTC datetime
        - file_size: Size of original file
    
    Security:
        - Decryption happens in memory only
        - No plaintext file is written to disk
        - Does NOT modify evidence or stored hash
        - Read-only operation
    """
    verification_timestamp = datetime.utcnow()
    
    # Fetch evidence record
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    
    if not evidence:
        return {
            "evidence_id": str(evidence_id),
            "original_hash": None,
            "computed_hash": None,
            "integrity_status": "NOT_FOUND",
            "verification_timestamp": verification_timestamp,
            "file_size": None,
            "primary_algorithm": "sha256_v1",
            "secondary_algorithm": security_config.MIGRATION_HASH_ALGORITHM if security_config.ENABLE_DUAL_HASH else None,
            "secondary_original_hash": None,
            "secondary_computed_hash": None,
            "secondary_status": None,
            "dual_hash_enabled": bool(security_config.ENABLE_DUAL_HASH),
        }
    
    original_hash = evidence.sha256_hash
    storage_path = evidence.storage_path
    
    try:
        # Step 1: Read encrypted file from storage
        encrypted_data = read_encrypted_file(storage_path)
        
    except FileNotFoundError as e:
        # Evidence file is missing from storage - critical issue!
        return {
            "evidence_id": str(evidence_id),
            "original_hash": original_hash,
            "computed_hash": None,
            "integrity_status": IntegrityStatus.FILE_MISSING,
            "verification_timestamp": verification_timestamp,
            "file_size": evidence.file_size,
            "error": str(e),
            "primary_algorithm": "sha256_v1",
            "secondary_algorithm": security_config.MIGRATION_HASH_ALGORITHM if security_config.ENABLE_DUAL_HASH else None,
            "secondary_original_hash": None,
            "secondary_computed_hash": None,
            "secondary_status": None,
            "dual_hash_enabled": bool(security_config.ENABLE_DUAL_HASH),
        }
    
    try:
        decryption_key = resolve_evidence_data_key(
            db=db,
            evidence_id=evidence.id,
            kms_provider=get_kms_provider(),
            user_id=verifier_user_id,
            action="DEK_UNWRAP_FOR_VERIFY",
        ) or MASTER_ENCRYPTION_KEY

        # Step 2: Decrypt file in memory
        decrypted_data = decrypt_file(encrypted_data, decryption_key)
        
    except Exception as e:
        # Decryption failed - could indicate tampering or wrong key
        return {
            "evidence_id": str(evidence_id),
            "original_hash": original_hash,
            "computed_hash": None,
            "integrity_status": IntegrityStatus.DECRYPTION_FAILED,
            "verification_timestamp": verification_timestamp,
            "file_size": evidence.file_size,
            "error": str(e),
            "primary_algorithm": "sha256_v1",
            "secondary_algorithm": security_config.MIGRATION_HASH_ALGORITHM if security_config.ENABLE_DUAL_HASH else None,
            "secondary_original_hash": None,
            "secondary_computed_hash": None,
            "secondary_status": None,
            "dual_hash_enabled": bool(security_config.ENABLE_DUAL_HASH),
        }
    
    # Step 3: Recompute SHA-256 hash of decrypted content
    computed_hash = compute_sha256(decrypted_data)
    
    # Step 4: Compare hashes
    if computed_hash == original_hash:
        integrity_status = IntegrityStatus.VALID
    else:
        integrity_status = IntegrityStatus.COMPROMISED

    secondary_algorithm: Optional[str] = None
    secondary_original_hash: Optional[str] = None
    secondary_computed_hash: Optional[str] = None
    secondary_status: Optional[str] = None

    if security_config.ENABLE_DUAL_HASH:
        secondary_algorithm = security_config.MIGRATION_HASH_ALGORITHM
        secondary_original_hash = get_stored_evidence_hash(db, evidence.id, secondary_algorithm)
        secondary_computed_hash = compute_hash_for_algorithm_id(decrypted_data, secondary_algorithm)

        if secondary_original_hash is None:
            secondary_status = SecondaryHashStatus.NOT_ENROLLED
        elif secondary_computed_hash == secondary_original_hash:
            secondary_status = SecondaryHashStatus.VALID
        else:
            secondary_status = SecondaryHashStatus.COMPROMISED
            integrity_status = IntegrityStatus.COMPROMISED
    
    return {
        "evidence_id": str(evidence_id),
        "original_hash": original_hash,
        "computed_hash": computed_hash,
        "integrity_status": integrity_status,
        "verification_timestamp": verification_timestamp,
        "file_size": evidence.file_size,
        "primary_algorithm": "sha256_v1",
        "secondary_algorithm": secondary_algorithm,
        "secondary_original_hash": secondary_original_hash,
        "secondary_computed_hash": secondary_computed_hash,
        "secondary_status": secondary_status,
        "dual_hash_enabled": bool(security_config.ENABLE_DUAL_HASH),
    }
