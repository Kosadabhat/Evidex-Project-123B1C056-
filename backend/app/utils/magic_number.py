"""Magic-number based file content verification to prevent MIME spoofing."""

from typing import Tuple


MAGIC_SIGNATURES = {
    "application/pdf": [b"%PDF-"],
    "image/jpeg": [b"\xff\xd8\xff"],
    "image/png": [b"\x89PNG\r\n\x1a\n"],
    "image/gif": [b"GIF87a", b"GIF89a"],
    "image/bmp": [b"BM"],
    "application/zip": [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"],
    "application/x-rar-compressed": [b"Rar!\x1a\x07"],
    "application/msword": [b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"],
}


TEXT_MIME_TYPES = {"text/plain", "text/csv"}


def _looks_like_text(data: bytes) -> bool:
    if b"\x00" in data:
        return False

    sample = data[:2048]
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        return False

    return True


def validate_magic_number(data: bytes, mime_type: str, filename: str = "") -> Tuple[bool, str]:
    """Return (is_valid, reason) after checking content signature against declared MIME type."""

    if mime_type == "application/octet-stream":
        return True, "Generic binary type accepted"

    signatures = MAGIC_SIGNATURES.get(mime_type)
    if signatures:
        for signature in signatures:
            if data.startswith(signature):
                return True, "Signature matched"

        if mime_type in {"video/mp4", "video/quicktime"} and len(data) > 12 and data[4:8] == b"ftyp":
            return True, "Container signature matched"

        return False, f"File content does not match declared MIME type {mime_type}"

    if mime_type in {"video/mp4", "video/quicktime"}:
        if len(data) > 12 and data[4:8] == b"ftyp":
            return True, "Container signature matched"
        return False, f"File content does not match declared MIME type {mime_type}"

    if mime_type == "video/mpeg":
        if data.startswith(b"\x00\x00\x01\xba") or data.startswith(b"\x00\x00\x01\xb3"):
            return True, "MPEG signature matched"
        return False, f"File content does not match declared MIME type {mime_type}"

    if mime_type in TEXT_MIME_TYPES:
        if _looks_like_text(data):
            return True, "Text payload validated"
        return False, f"File content does not look like valid {mime_type}"

    # Unknown MIME type that passed allowlist but has no strict signature rule.
    return True, "No strict signature rule configured"
