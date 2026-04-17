"""MFA recovery backup code management."""

from datetime import datetime
import hashlib
import secrets
from typing import List, Tuple
from uuid import UUID

from sqlalchemy.orm import Session

from app.db.models import MfaBackupCode, MfaCredential


def _hash_backup_code(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def _generate_backup_code() -> str:
    # Human-friendly format, still sufficiently random for one-time emergency use.
    return secrets.token_hex(4).upper()


def regenerate_backup_codes(db: Session, user_id: UUID, count: int = 8) -> List[str]:
    """Replace existing backup codes and return plaintext codes once."""

    db.query(MfaBackupCode).filter(MfaBackupCode.user_id == user_id).delete()

    plain_codes: List[str] = []
    for _ in range(count):
        code = _generate_backup_code()
        plain_codes.append(code)
        db.add(
            MfaBackupCode(
                user_id=user_id,
                code_hash=_hash_backup_code(code),
                created_at=datetime.utcnow(),
            )
        )

    db.commit()
    return plain_codes


def verify_and_consume_backup_code(db: Session, user_id: UUID, code: str) -> bool:
    """Validate and consume a backup code (single-use)."""

    code_hash = _hash_backup_code(code.strip().upper())
    backup_code = db.query(MfaBackupCode).filter(
        MfaBackupCode.user_id == user_id,
        MfaBackupCode.code_hash == code_hash,
        MfaBackupCode.used_at.is_(None),
    ).first()

    if not backup_code:
        return False

    backup_code.used_at = datetime.utcnow()
    db.commit()
    return True


def admin_reset_user_mfa(db: Session, target_user_id: UUID) -> Tuple[bool, int]:
    """Disable user's MFA and delete all backup codes."""

    credential = db.query(MfaCredential).filter(MfaCredential.user_id == target_user_id).first()
    mfa_was_enabled = bool(credential and credential.enabled)

    if credential:
        credential.enabled = False
        credential.updated_at = datetime.utcnow()

    backup_codes_cleared = db.query(MfaBackupCode).filter(
        MfaBackupCode.user_id == target_user_id
    ).delete()

    db.commit()
    return mfa_was_enabled, backup_codes_cleared
