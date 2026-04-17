"""RFC3161 trusted timestamp integration with safe local fallback."""

import hashlib
import json
from datetime import datetime
from typing import Any, Dict

from app.core.config import (
    ALLOW_LOCAL_TSA_FALLBACK,
    RFC3161_TSA_TIMEOUT_SECONDS,
    RFC3161_TSA_URL,
)
from app.services.custody_signing import sign_payload


def _canonical_bytes(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def create_timestamp_attestation(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Create trusted timestamp attestation.

    If RFC3161 TSA is configured and rfc3161ng is available, attempts remote TSA stamping.
    Otherwise uses a signed local fallback attestation in development mode.
    """

    canonical = _canonical_bytes(payload)
    message_imprint = hashlib.sha256(canonical).hexdigest()

    if RFC3161_TSA_URL:
        try:
            # Optional dependency path for real RFC3161 TSA integration.
            from rfc3161ng import RemoteTimestamper  # type: ignore

            timestamper = RemoteTimestamper(RFC3161_TSA_URL, timeout=RFC3161_TSA_TIMEOUT_SECONDS)
            ts_response = timestamper(data=canonical, return_tsr=True)
            ts_token = ts_response.dump()

            return {
                "message_imprint": message_imprint,
                "token": ts_token.hex(),
                "policy_oid": None,
                "serial_number": None,
                "generated_at": datetime.utcnow(),
                "source": "RFC3161",
                "tsa_url": RFC3161_TSA_URL,
            }
        except Exception:
            if not ALLOW_LOCAL_TSA_FALLBACK:
                raise

    # Development-safe fallback when TSA is unavailable.
    fallback_payload = {
        "message_imprint": message_imprint,
        "generated_at": datetime.utcnow().isoformat(),
        "source": "LOCAL_FALLBACK",
    }

    return {
        "message_imprint": message_imprint,
        "token": sign_payload(fallback_payload),
        "policy_oid": None,
        "serial_number": None,
        "generated_at": datetime.utcnow(),
        "source": "LOCAL_FALLBACK",
        "tsa_url": RFC3161_TSA_URL or "local://evidex-fallback",
    }
