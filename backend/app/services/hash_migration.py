"""Dual-hash migration orchestration services for Module 16."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from uuid import UUID

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.config import MASTER_ENCRYPTION_KEY, security_config
from app.db.models import Evidence, EvidenceHashRecord
from app.services.crypto import compute_hash_for_algorithm_id, decrypt_file
from app.services.key_management import resolve_evidence_data_key
from app.services.kms import get_kms_provider
from app.services.storage import read_encrypted_file


def _validate_algorithm_id(algorithm_id: str) -> str:
    normalized = algorithm_id.strip()
    if normalized not in security_config.SUPPORTED_HASH_ALGORITHMS:
        supported = ", ".join(sorted(security_config.SUPPORTED_HASH_ALGORITHMS.keys()))
        raise ValueError(f"Unsupported hash algorithm id '{algorithm_id}'. Supported values: {supported}")
    return normalized


def upsert_evidence_hash_record(
    db: Session,
    *,
    evidence_id: UUID,
    algorithm_id: str,
    hash_value: str,
) -> EvidenceHashRecord:
    normalized_algorithm = _validate_algorithm_id(algorithm_id)
    record = db.query(EvidenceHashRecord).filter(
        EvidenceHashRecord.evidence_id == evidence_id,
        EvidenceHashRecord.algorithm_id == normalized_algorithm,
    ).first()

    if record:
        record.hash_value = hash_value
        db.flush()
        return record

    record = EvidenceHashRecord(
        evidence_id=evidence_id,
        algorithm_id=normalized_algorithm,
        hash_value=hash_value,
    )
    db.add(record)
    db.flush()
    return record


def get_stored_evidence_hash(db: Session, evidence_id: UUID, algorithm_id: str) -> Optional[str]:
    normalized_algorithm = _validate_algorithm_id(algorithm_id)
    record = db.query(EvidenceHashRecord).filter(
        EvidenceHashRecord.evidence_id == evidence_id,
        EvidenceHashRecord.algorithm_id == normalized_algorithm,
    ).first()
    return record.hash_value if record else None


def get_hash_migration_runtime_state(db: Session) -> Dict[str, Any]:
    migration_algorithm = _validate_algorithm_id(security_config.MIGRATION_HASH_ALGORITHM)
    total_evidence = int(db.query(func.count(Evidence.id)).scalar() or 0)
    migrated_evidence = int(
        db.query(func.count(func.distinct(EvidenceHashRecord.evidence_id))).filter(
            EvidenceHashRecord.algorithm_id == migration_algorithm
        ).scalar()
        or 0
    )
    pending_evidence = max(total_evidence - migrated_evidence, 0)
    coverage_percent = 100.0 if total_evidence == 0 else round((migrated_evidence / total_evidence) * 100, 2)

    return {
        "enabled": bool(security_config.ENABLE_DUAL_HASH),
        "current_algorithm": security_config.CURRENT_HASH_ALGORITHM,
        "migration_algorithm": migration_algorithm,
        "total_evidence": total_evidence,
        "migrated_evidence": migrated_evidence,
        "pending_evidence": pending_evidence,
        "coverage_percent": coverage_percent,
        "supported_algorithms": sorted(security_config.SUPPORTED_HASH_ALGORITHMS.keys()),
    }


def start_dual_hash_migration(db: Session, migration_algorithm: str) -> Dict[str, Any]:
    normalized_algorithm = _validate_algorithm_id(migration_algorithm)
    if normalized_algorithm == security_config.CURRENT_HASH_ALGORITHM:
        raise ValueError("Migration algorithm must differ from current algorithm")

    security_config.ENABLE_DUAL_HASH = True
    security_config.MIGRATION_HASH_ALGORITHM = normalized_algorithm
    return get_hash_migration_runtime_state(db)


def rollback_dual_hash_migration(db: Session) -> Dict[str, Any]:
    security_config.ENABLE_DUAL_HASH = False
    return get_hash_migration_runtime_state(db)


def finalize_hash_migration(db: Session) -> Dict[str, Any]:
    state = get_hash_migration_runtime_state(db)
    if not state["enabled"]:
        raise ValueError("Dual-hash migration is not enabled")
    if state["pending_evidence"] > 0:
        raise ValueError("Cannot finalize migration while pending evidence backfill remains")

    migration_config = security_config.SUPPORTED_HASH_ALGORITHMS[state["migration_algorithm"]]
    if int(migration_config.get("key_size", 0)) > 256:
        raise ValueError(
            "Finalization requires a 256-bit digest algorithm due legacy primary hash column constraints"
        )

    security_config.CURRENT_HASH_ALGORITHM = state["migration_algorithm"]
    security_config.ENABLE_DUAL_HASH = False
    return get_hash_migration_runtime_state(db)


def maybe_store_upload_migration_hash(db: Session, evidence_id: UUID, file_content: bytes) -> Optional[Dict[str, str]]:
    if not security_config.ENABLE_DUAL_HASH:
        return None

    migration_algorithm = _validate_algorithm_id(security_config.MIGRATION_HASH_ALGORITHM)
    migration_hash = compute_hash_for_algorithm_id(file_content, migration_algorithm)
    upsert_evidence_hash_record(
        db,
        evidence_id=evidence_id,
        algorithm_id=migration_algorithm,
        hash_value=migration_hash,
    )
    return {
        "algorithm": migration_algorithm,
        "hash": migration_hash,
    }


def run_hash_backfill_batch(
    db: Session,
    *,
    limit: int,
    actor_user_id: Optional[UUID] = None,
) -> Dict[str, Any]:
    if limit < 1 or limit > 2000:
        raise ValueError("limit must be between 1 and 2000")

    state = get_hash_migration_runtime_state(db)
    if not state["enabled"]:
        raise ValueError("Dual-hash migration is not enabled")

    migration_algorithm = state["migration_algorithm"]
    existing_subquery = db.query(EvidenceHashRecord.evidence_id).filter(
        EvidenceHashRecord.algorithm_id == migration_algorithm
    )
    candidates: List[Evidence] = db.query(Evidence).filter(
        ~Evidence.id.in_(existing_subquery)
    ).order_by(Evidence.created_at.asc()).limit(limit).all()

    processed = 0
    stored = 0
    failed = 0
    errors: List[str] = []

    for evidence in candidates:
        processed += 1
        try:
            encrypted_data = read_encrypted_file(evidence.storage_path)
            decryption_key = resolve_evidence_data_key(
                db=db,
                evidence_id=evidence.id,
                kms_provider=get_kms_provider(),
                user_id=actor_user_id,
                action="DEK_UNWRAP_FOR_HASH_MIGRATION_BACKFILL",
            ) or MASTER_ENCRYPTION_KEY
            decrypted = decrypt_file(encrypted_data, decryption_key)
            migration_hash = compute_hash_for_algorithm_id(decrypted, migration_algorithm)

            upsert_evidence_hash_record(
                db,
                evidence_id=evidence.id,
                algorithm_id=migration_algorithm,
                hash_value=migration_hash,
            )
            stored += 1
        except Exception as exc:  # pragma: no cover - defensive path for operational resilience
            failed += 1
            errors.append(f"{evidence.id}: {str(exc)}")

    db.commit()
    updated_state = get_hash_migration_runtime_state(db)

    return {
        "processed": processed,
        "stored": stored,
        "failed": failed,
        "errors": errors[:25],
        "status": updated_state,
    }
