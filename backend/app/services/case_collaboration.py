"""Signed collaboration helpers for case notes and comments."""

from datetime import datetime
from typing import Dict

from app.db.models import CaseCollaborationComment, CaseNote
from app.services.custody_signing import (
    get_public_key_b64,
    get_signing_key_id,
    sign_payload,
    verify_payload_signature,
)


def build_case_note_payload(
    *,
    case_id: str,
    author_id: str,
    note: str,
    note_type: str,
    created_at: datetime,
) -> Dict[str, str]:
    return {
        "case_id": case_id,
        "author_id": author_id,
        "note": note,
        "note_type": note_type,
        "created_at": created_at.isoformat(),
    }


def build_case_comment_payload(
    *,
    case_id: str,
    author_id: str,
    comment: str,
    created_at: datetime,
) -> Dict[str, str]:
    return {
        "case_id": case_id,
        "author_id": author_id,
        "comment": comment,
        "created_at": created_at.isoformat(),
    }


def sign_case_note_payload(payload: Dict[str, str]) -> Dict[str, str]:
    return {
        "signature": sign_payload(payload),
        "signature_key_id": get_signing_key_id(),
        "public_key": get_public_key_b64(),
    }


def sign_case_comment_payload(payload: Dict[str, str]) -> Dict[str, str]:
    return {
        "signature": sign_payload(payload),
        "signature_key_id": get_signing_key_id(),
        "public_key": get_public_key_b64(),
    }


def verify_case_note_signature(note: CaseNote) -> bool:
    payload = build_case_note_payload(
        case_id=str(note.case_id),
        author_id=str(note.author_id),
        note=note.note,
        note_type=note.note_type,
        created_at=note.created_at,
    )
    return verify_payload_signature(payload, note.signature)


def verify_case_comment_signature(comment: CaseCollaborationComment) -> bool:
    payload = build_case_comment_payload(
        case_id=str(comment.case_id),
        author_id=str(comment.author_id),
        comment=comment.comment,
        created_at=comment.created_at,
    )
    return verify_payload_signature(payload, comment.signature)
