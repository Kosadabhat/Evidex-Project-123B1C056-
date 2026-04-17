"""Envelope key-management services for evidence encryption."""

from dataclasses import dataclass
from datetime import datetime
from typing import Optional
from uuid import UUID

from sqlalchemy.orm import Session

from app.db.models import Evidence, EvidenceEncryptionKey, KeyAccessAudit
from app.services.crypto import decrypt_file, encrypt_file, generate_encryption_key
from app.services.kms import KMSProvider, get_kms_provider
from app.services.storage import read_encrypted_file, save_encrypted_file
from app.utils.key_wrap import unwrap_data_key


@dataclass
class BreakGlassRecoveryResult:
    record: EvidenceEncryptionKey
    recovery_performed: bool
    key_id_before: Optional[str]
    key_id_after: Optional[str]
    version_before: Optional[int]
    version_after: Optional[int]
    details: str


def log_key_access_event(
    db: Session,
    wrapping_key_id: str,
    action: str,
    success: bool,
    evidence_id: Optional[UUID] = None,
    user_id: Optional[UUID] = None,
    details: Optional[str] = None,
) -> None:
    db.add(
        KeyAccessAudit(
            evidence_id=evidence_id,
            user_id=user_id,
            wrapping_key_id=wrapping_key_id,
            action=action,
            success=success,
            details=details,
        )
    )


def upsert_evidence_data_key(
    db: Session,
    evidence_id: UUID,
    data_key: bytes,
    kms_provider: Optional[KMSProvider] = None,
    actor_user_id: Optional[UUID] = None,
    algorithm: str = "AES-256-GCM",
    action: str = "DEK_WRAPPED",
) -> EvidenceEncryptionKey:
    """Create or update wrapped per-evidence key record."""

    provider = kms_provider or get_kms_provider()
    wrapped_data_key = provider.wrap_data_key(data_key)
    now = datetime.utcnow()

    record = db.query(EvidenceEncryptionKey).filter(EvidenceEncryptionKey.evidence_id == evidence_id).first()
    if record is None:
        record = EvidenceEncryptionKey(
            evidence_id=evidence_id,
            wrapped_data_key=wrapped_data_key,
            wrapping_key_id=provider.key_id,
            algorithm=algorithm,
            version=1,
            created_at=now,
        )
        db.add(record)
    else:
        record.wrapped_data_key = wrapped_data_key
        record.wrapping_key_id = provider.key_id
        record.algorithm = algorithm
        record.version += 1
        record.rotated_at = now

    log_key_access_event(
        db=db,
        evidence_id=evidence_id,
        user_id=actor_user_id,
        wrapping_key_id=provider.key_id,
        action=action,
        success=True,
        details=f"algorithm={algorithm}; version={record.version}; provider={provider.provider_name}",
    )

    return record


def resolve_evidence_data_key(
    db: Session,
    evidence_id: UUID,
    kms_provider: Optional[KMSProvider] = None,
    user_id: Optional[UUID] = None,
    action: str = "DEK_UNWRAPPED",
) -> Optional[bytes]:
    """Resolve the per-evidence key if envelope record exists; otherwise return None."""

    record = db.query(EvidenceEncryptionKey).filter(EvidenceEncryptionKey.evidence_id == evidence_id).first()
    if record is None:
        return None

    provider = kms_provider or get_kms_provider(record.wrapping_key_id)

    try:
        data_key = provider.unwrap_data_key(record.wrapped_data_key)
        log_key_access_event(
            db=db,
            evidence_id=evidence_id,
            user_id=user_id,
            wrapping_key_id=record.wrapping_key_id,
            action=action,
            success=True,
            details=f"resolved_version={record.version}; provider={provider.provider_name}",
        )
        return data_key
    except Exception as exc:
        log_key_access_event(
            db=db,
            evidence_id=evidence_id,
            user_id=user_id,
            wrapping_key_id=record.wrapping_key_id,
            action=action,
            success=False,
            details=f"error={str(exc)}",
        )
        return None


def rotate_evidence_data_key(
    db: Session,
    evidence: Evidence,
    actor_user_id: UUID,
    kms_provider: Optional[KMSProvider] = None,
    legacy_fallback_key: Optional[bytes] = None,
    legacy_fallback_key_id: str = "legacy-master-key",
) -> EvidenceEncryptionKey:
    """Rotate per-evidence data key and re-encrypt stored ciphertext in place."""

    provider = kms_provider or get_kms_provider()

    encrypted_data = read_encrypted_file(evidence.storage_path)

    existing_data_key = resolve_evidence_data_key(
        db=db,
        evidence_id=evidence.id,
        kms_provider=provider,
        user_id=actor_user_id,
        action="DEK_UNWRAP_FOR_ROTATION",
    )

    if existing_data_key is None:
        if legacy_fallback_key is None:
            raise ValueError("Unable to rotate key: no existing DEK and no legacy fallback key")

        existing_data_key = legacy_fallback_key
        log_key_access_event(
            db=db,
            evidence_id=evidence.id,
            user_id=actor_user_id,
            wrapping_key_id=legacy_fallback_key_id,
            action="DEK_ROTATION_FALLBACK_MASTER_KEY",
            success=True,
            details="Legacy evidence without per-evidence key record",
        )

    plaintext_data = decrypt_file(encrypted_data, existing_data_key)

    new_data_key = generate_encryption_key()
    re_encrypted_data = encrypt_file(plaintext_data, new_data_key)
    evidence.storage_path = save_encrypted_file(evidence.id, re_encrypted_data)

    return upsert_evidence_data_key(
        db=db,
        evidence_id=evidence.id,
        data_key=new_data_key,
        kms_provider=provider,
        actor_user_id=actor_user_id,
        action="DEK_ROTATED",
    )


def break_glass_recover_wrapped_key(
    db: Session,
    evidence_id: UUID,
    actor_user_id: UUID,
    kms_provider: Optional[KMSProvider] = None,
    emergency_wrapping_key: Optional[bytes] = None,
    emergency_key_id: str = "legacy-master-key",
) -> BreakGlassRecoveryResult:
    """Emergency recovery flow to rewrap DEK when active KMS cannot unwrap existing payload."""

    provider = kms_provider or get_kms_provider()
    record = db.query(EvidenceEncryptionKey).filter(EvidenceEncryptionKey.evidence_id == evidence_id).first()
    if record is None:
        raise ValueError("No wrapped key record exists for this evidence")

    key_id_before = record.wrapping_key_id
    version_before = record.version

    try:
        provider.unwrap_data_key(record.wrapped_data_key)
        log_key_access_event(
            db=db,
            evidence_id=evidence_id,
            user_id=actor_user_id,
            wrapping_key_id=provider.key_id,
            action="BREAK_GLASS_NOT_REQUIRED",
            success=True,
            details="Active KMS provider can already unwrap key",
        )
        return BreakGlassRecoveryResult(
            record=record,
            recovery_performed=False,
            key_id_before=key_id_before,
            key_id_after=record.wrapping_key_id,
            version_before=version_before,
            version_after=record.version,
            details="Recovery not required: active KMS can unwrap DEK",
        )
    except Exception as exc:
        log_key_access_event(
            db=db,
            evidence_id=evidence_id,
            user_id=actor_user_id,
            wrapping_key_id=provider.key_id,
            action="BREAK_GLASS_PRIMARY_UNWRAP_FAILED",
            success=False,
            details=f"error={str(exc)}",
        )

    if emergency_wrapping_key is None:
        raise ValueError("Emergency recovery key is required for break-glass operation")

    try:
        recovered_dek = unwrap_data_key(record.wrapped_data_key, emergency_wrapping_key)
    except Exception as exc:
        log_key_access_event(
            db=db,
            evidence_id=evidence_id,
            user_id=actor_user_id,
            wrapping_key_id=emergency_key_id,
            action="BREAK_GLASS_EMERGENCY_UNWRAP_FAILED",
            success=False,
            details=f"error={str(exc)}",
        )
        raise ValueError("Break-glass recovery failed: unable to recover DEK with emergency key") from exc

    record.wrapped_data_key = provider.wrap_data_key(recovered_dek)
    record.wrapping_key_id = provider.key_id
    record.version += 1
    record.rotated_at = datetime.utcnow()

    log_key_access_event(
        db=db,
        evidence_id=evidence_id,
        user_id=actor_user_id,
        wrapping_key_id=provider.key_id,
        action="BREAK_GLASS_RECOVERY_REWRAP_SUCCESS",
        success=True,
        details=f"version_before={version_before}; version_after={record.version}",
    )

    return BreakGlassRecoveryResult(
        record=record,
        recovery_performed=True,
        key_id_before=key_id_before,
        key_id_after=record.wrapping_key_id,
        version_before=version_before,
        version_after=record.version,
        details="DEK recovered with emergency key and rewrapped with active KMS provider",
    )
