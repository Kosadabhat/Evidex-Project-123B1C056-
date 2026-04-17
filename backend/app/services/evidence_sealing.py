"""Digital signature and sealing services for evidence records."""

import json
from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import security_config
from app.db.models import Evidence, EvidenceSealApproval, EvidenceSealRecord
from app.services.custody_signing import (
    get_public_key_b64,
    get_signing_key_id,
    sign_payload,
    verify_payload_signature,
)
from app.services.integrity import IntegrityStatus, verify_evidence_integrity
from app.services.timestamp_authority import create_timestamp_attestation


def build_evidence_signature_payload(evidence: Evidence) -> Dict[str, Any]:
    """Build canonical signed payload for an evidence record."""

    return {
        "evidence_id": str(evidence.id),
        "filename": evidence.filename,
        "file_type": evidence.file_type,
        "file_size": evidence.file_size,
        "sha256_hash": evidence.sha256_hash,
        "uploaded_by": str(evidence.uploaded_by),
        "created_at": evidence.created_at.isoformat() if evidence.created_at else None,
    }


def sign_evidence_at_intake(db: Session, evidence: Evidence, signed_by: UUID) -> EvidenceSealRecord:
    """Create/update evidence signature record at intake time."""

    payload = build_evidence_signature_payload(evidence)
    payload_signature = sign_payload(payload)
    timestamp_attestation = create_timestamp_attestation(payload)
    now = datetime.utcnow()

    record = db.query(EvidenceSealRecord).filter(EvidenceSealRecord.evidence_id == evidence.id).first()

    if record is None:
        record = EvidenceSealRecord(
            evidence_id=evidence.id,
            payload_json=json.dumps(payload, sort_keys=True),
            payload_signature=payload_signature,
            signature_key_id=get_signing_key_id(),
            public_key=get_public_key_b64(),
            signed_by=signed_by,
            signed_at=now,
            sealed=False,
            tsa_token=timestamp_attestation["token"],
            tsa_message_imprint=timestamp_attestation["message_imprint"],
            tsa_policy_oid=timestamp_attestation["policy_oid"],
            tsa_serial_number=timestamp_attestation["serial_number"],
            tsa_generated_at=timestamp_attestation["generated_at"],
            tsa_source=timestamp_attestation["source"],
            tsa_url=timestamp_attestation["tsa_url"],
            created_at=now,
            updated_at=now,
        )
        db.add(record)
    else:
        record.payload_json = json.dumps(payload, sort_keys=True)
        record.payload_signature = payload_signature
        record.signature_key_id = get_signing_key_id()
        record.public_key = get_public_key_b64()
        record.signed_by = signed_by
        record.signed_at = now
        record.tsa_token = timestamp_attestation["token"]
        record.tsa_message_imprint = timestamp_attestation["message_imprint"]
        record.tsa_policy_oid = timestamp_attestation["policy_oid"]
        record.tsa_serial_number = timestamp_attestation["serial_number"]
        record.tsa_generated_at = timestamp_attestation["generated_at"]
        record.tsa_source = timestamp_attestation["source"]
        record.tsa_url = timestamp_attestation["tsa_url"]
        record.updated_at = now

    return record


def get_evidence_signature_record(db: Session, evidence_id: UUID) -> Optional[EvidenceSealRecord]:
    return db.query(EvidenceSealRecord).filter(EvidenceSealRecord.evidence_id == evidence_id).first()


def list_evidence_signature_approvals(db: Session, evidence_id: UUID) -> List[EvidenceSealApproval]:
    return db.query(EvidenceSealApproval).filter(
        EvidenceSealApproval.evidence_id == evidence_id
    ).order_by(EvidenceSealApproval.signed_at.asc()).all()


def add_evidence_signature_approval(
    db: Session,
    evidence_id: UUID,
    signer_id: UUID,
    signer_role: str,
) -> EvidenceSealApproval:
    """Add a co-signer approval for evidence sealing workflow."""

    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found")

    if evidence.status == "DELETED":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Deleted evidence cannot be co-signed")

    primary_signature = get_evidence_signature_record(db, evidence_id)
    if not primary_signature:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Primary evidence signature is missing; upload signature must exist first",
        )

    if primary_signature.signed_by == signer_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Primary signer cannot add duplicate co-signature",
        )

    existing = db.query(EvidenceSealApproval).filter(
        EvidenceSealApproval.evidence_id == evidence_id,
        EvidenceSealApproval.signer_id == signer_id,
    ).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Signer has already approved this evidence",
        )

    payload = build_evidence_signature_payload(evidence)
    approval_signature = sign_payload(payload)
    signature_valid = verify_payload_signature(payload, approval_signature, get_public_key_b64())
    timestamp_attestation = create_timestamp_attestation(payload)

    approval = EvidenceSealApproval(
        evidence_id=evidence_id,
        signer_id=signer_id,
        signer_role=signer_role,
        payload_signature=approval_signature,
        signature_key_id=get_signing_key_id(),
        public_key=get_public_key_b64(),
        signed_at=datetime.utcnow(),
        signature_valid=signature_valid,
        verification_reason="Signature valid" if signature_valid else "Signature verification failed",
        tsa_token=timestamp_attestation["token"],
        tsa_message_imprint=timestamp_attestation["message_imprint"],
        tsa_policy_oid=timestamp_attestation["policy_oid"],
        tsa_serial_number=timestamp_attestation["serial_number"],
        tsa_generated_at=timestamp_attestation["generated_at"],
        tsa_source=timestamp_attestation["source"],
        tsa_url=timestamp_attestation["tsa_url"],
    )
    db.add(approval)
    db.commit()
    db.refresh(approval)
    return approval


def _verify_approval_signature(approval: EvidenceSealApproval, payload: Dict[str, Any]) -> bool:
    is_valid = verify_payload_signature(payload, approval.payload_signature, approval.public_key)
    approval.signature_valid = is_valid
    approval.verification_reason = "Signature valid" if is_valid else "Signature mismatch for canonical evidence payload"
    return is_valid


def _signature_counts(
    primary_valid: bool,
    approvals: List[EvidenceSealApproval],
    payload: Dict[str, Any],
) -> Dict[str, Any]:
    valid_approvals = 0
    invalid_approvals = 0
    approval_summaries: List[Dict[str, Any]] = []

    for approval in approvals:
        is_valid = _verify_approval_signature(approval, payload)
        if is_valid:
            valid_approvals += 1
        else:
            invalid_approvals += 1

        approval_summaries.append(
            {
                "approval_id": str(approval.id),
                "signer_id": str(approval.signer_id),
                "signer_role": approval.signer_role,
                "signature_valid": is_valid,
                "signed_at": approval.signed_at,
            }
        )

    total_valid_signatures = (1 if primary_valid else 0) + valid_approvals
    return {
        "valid_approvals": valid_approvals,
        "invalid_approvals": invalid_approvals,
        "total_signatures": 1 + len(approvals),
        "total_valid_signatures": total_valid_signatures,
        "approvals": approval_summaries,
    }


def verify_evidence_signature(
    db: Session,
    evidence_id: UUID,
    persist: bool = True,
    required_signatures: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify evidence-level digital signature against current canonical evidence payload."""

    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found")

    record = get_evidence_signature_record(db, evidence_id)
    approvals = list_evidence_signature_approvals(db, evidence_id)
    now = datetime.utcnow()

    minimum_required = required_signatures or security_config.EVIDENCE_SEAL_DEFAULT_MIN_SIGNATURES

    if not record:
        return {
            "evidence_id": evidence_id,
            "signature_present": False,
            "signature_valid": False,
            "signature_key_id": None,
            "signed_at": None,
            "sealed": False,
            "sealed_at": None,
            "sealed_by": None,
            "required_signatures": minimum_required,
            "total_signatures": 0,
            "total_valid_signatures": 0,
            "approvals": [],
            "verified_at": now,
            "verification_reason": "No evidence signature record exists",
        }

    payload = build_evidence_signature_payload(evidence)
    is_valid = verify_payload_signature(payload, record.payload_signature, record.public_key)
    counts = _signature_counts(is_valid, approvals, payload)
    verification_reason = "Signature valid" if is_valid else "Signature mismatch for canonical evidence payload"

    if persist:
        record.last_verified_at = now
        record.last_verification_valid = is_valid
        record.last_verification_reason = verification_reason
        record.updated_at = now
        db.commit()
        db.refresh(record)

    return {
        "evidence_id": evidence_id,
        "signature_present": True,
        "signature_valid": is_valid,
        "signature_key_id": record.signature_key_id,
        "signed_at": record.signed_at,
        "sealed": record.sealed,
        "sealed_at": record.sealed_at,
        "sealed_by": record.sealed_by,
        "required_signatures": minimum_required,
        "total_signatures": counts["total_signatures"],
        "total_valid_signatures": counts["total_valid_signatures"],
        "approvals": counts["approvals"],
        "verified_at": now,
        "verification_reason": verification_reason,
    }


def seal_evidence(
    db: Session,
    evidence_id: UUID,
    sealed_by: UUID,
    required_signatures: Optional[int] = None,
) -> Dict[str, Any]:
    """Seal evidence only when signature and integrity verification both pass."""

    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found")

    if evidence.status == "DELETED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Deleted evidence cannot be sealed",
        )

    minimum_required = required_signatures or security_config.EVIDENCE_SEAL_DEFAULT_MIN_SIGNATURES
    maximum_allowed = security_config.EVIDENCE_SEAL_MAX_SIGNATURES

    if minimum_required < 1 or minimum_required > maximum_allowed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"required_signatures must be between 1 and {maximum_allowed}",
        )

    signature_result = verify_evidence_signature(
        db,
        evidence_id,
        persist=False,
        required_signatures=minimum_required,
    )
    if not signature_result["signature_present"]:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Evidence must be digitally signed before sealing",
        )
    if not signature_result["signature_valid"]:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Evidence signature verification failed; sealing denied",
        )

    if signature_result["total_valid_signatures"] < minimum_required:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "Sealing requires additional valid co-signatures "
                f"(required={minimum_required}, valid={signature_result['total_valid_signatures']})"
            ),
        )

    integrity_result = verify_evidence_integrity(db, evidence_id, verifier_user_id=sealed_by)
    if integrity_result.get("integrity_status") != IntegrityStatus.VALID:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "Evidence integrity verification failed; sealing denied "
                f"(status={integrity_result.get('integrity_status')})"
            ),
        )

    record = get_evidence_signature_record(db, evidence_id)
    if not record:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Evidence signature record is missing",
        )

    now = datetime.utcnow()
    evidence.status = "SEALED"
    evidence.status_updated_at = now

    record.sealed = True
    record.sealed_at = now
    record.sealed_by = sealed_by
    record.last_verified_at = now
    record.last_verification_valid = True
    record.last_verification_reason = "Sealed after successful signature and integrity verification"
    record.updated_at = now

    db.commit()
    db.refresh(record)
    db.refresh(evidence)

    return {
        "evidence_id": evidence_id,
        "status": evidence.status,
        "sealed": record.sealed,
        "sealed_at": record.sealed_at,
        "sealed_by": record.sealed_by,
        "signature_key_id": record.signature_key_id,
        "signature_valid": True,
        "integrity_status": integrity_result.get("integrity_status"),
        "required_signatures": minimum_required,
        "total_valid_signatures": signature_result["total_valid_signatures"],
        "approvals": signature_result["approvals"],
    }
