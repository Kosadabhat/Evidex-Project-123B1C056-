"""Digital signature helpers for custody events and signed custody exports."""

import base64
import json
from datetime import datetime
from uuid import UUID
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.core.config import CUSTODY_SIGNING_PRIVATE_KEY, CUSTODY_SIGNING_KEY_ID


def _private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(CUSTODY_SIGNING_PRIVATE_KEY)


def get_signing_key_id() -> str:
    return CUSTODY_SIGNING_KEY_ID


def get_public_key_b64() -> str:
    public_bytes = _private_key().public_key().public_bytes_raw()
    return base64.b64encode(public_bytes).decode("ascii")


def _custody_event_message(
    prev_hash: Optional[str],
    evidence_id: UUID,
    action: str,
    performed_by: UUID,
    timestamp: datetime,
    curr_hash: str,
) -> bytes:
    message = "|".join([
        prev_hash or "",
        str(evidence_id),
        action,
        str(performed_by),
        timestamp.isoformat(),
        curr_hash,
    ])
    return message.encode("utf-8")


def sign_custody_event(
    prev_hash: Optional[str],
    evidence_id: UUID,
    action: str,
    performed_by: UUID,
    timestamp: datetime,
    curr_hash: str,
) -> str:
    signature = _private_key().sign(
        _custody_event_message(prev_hash, evidence_id, action, performed_by, timestamp, curr_hash)
    )
    return base64.b64encode(signature).decode("ascii")


def verify_custody_event_signature(
    prev_hash: Optional[str],
    evidence_id: UUID,
    action: str,
    performed_by: UUID,
    timestamp: datetime,
    curr_hash: str,
    signature_b64: str,
    public_key_b64: Optional[str] = None,
) -> bool:
    try:
        public_key_bytes = base64.b64decode(public_key_b64) if public_key_b64 else _private_key().public_key().public_bytes_raw()
        public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        signature = base64.b64decode(signature_b64)
        public_key.verify(
            signature,
            _custody_event_message(prev_hash, evidence_id, action, performed_by, timestamp, curr_hash),
        )
        return True
    except Exception:
        return False


def _json_default(value: Any) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    return str(value)


def sign_payload(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=_json_default).encode("utf-8")
    signature = _private_key().sign(canonical)
    return base64.b64encode(signature).decode("ascii")


def verify_payload_signature(
    payload: Dict[str, Any],
    signature_b64: str,
    public_key_b64: Optional[str] = None,
) -> bool:
    try:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=_json_default).encode("utf-8")
        public_key_bytes = base64.b64decode(public_key_b64) if public_key_b64 else _private_key().public_key().public_bytes_raw()
        public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        signature = base64.b64decode(signature_b64)
        public_key.verify(signature, canonical)
        return True
    except Exception:
        return False
