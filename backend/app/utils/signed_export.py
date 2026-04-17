"""Pure utilities for signed custody export verification."""

from typing import Dict

from app.services.custody_signing import verify_payload_signature


def verify_signed_custody_export_payload(export_bundle: Dict) -> bool:
    payload = export_bundle.get("payload")
    signature = export_bundle.get("payload_signature")
    public_key = export_bundle.get("public_key")

    if not isinstance(payload, dict) or not isinstance(signature, str) or not isinstance(public_key, str):
        return False

    return verify_payload_signature(payload, signature, public_key)
