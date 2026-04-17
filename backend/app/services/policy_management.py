"""Policy governance services for Module 16 configuration management."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, Optional
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import security_config
from app.db.models import SecurityPolicyChangeRequest, SecurityPolicyVersion

POLICY_RETENTION = "RETENTION_POLICY"
POLICY_ALERTING = "ALERTING_POLICY"

SUPPORTED_POLICIES = {POLICY_RETENTION, POLICY_ALERTING}


def _retention_defaults() -> Dict[str, float]:
    return {
        "default_days": float(security_config.RETENTION_POLICY_DEFAULT),
        "min_days": float(security_config.RETENTION_POLICY_MIN),
        "max_days": float(security_config.RETENTION_POLICY_MAX),
        "archive_grace_days": float(security_config.RETENTION_ARCHIVE_GRACE_DAYS),
        "enforcement_batch_size": float(security_config.RETENTION_ENFORCEMENT_BATCH_SIZE),
        "deletion_min_approvals": float(security_config.EVIDENCE_DELETION_MIN_APPROVALS),
    }


def _alerting_defaults() -> Dict[str, float]:
    return {
        "brute_force_threshold": float(security_config.BRUTE_FORCE_THRESHOLD),
        "brute_force_window_minutes": float(security_config.BRUTE_FORCE_WINDOW_MINUTES),
        "mass_access_threshold": float(security_config.MASS_ACCESS_THRESHOLD),
        "mass_access_window_minutes": float(security_config.MASS_ACCESS_WINDOW_MINUTES),
    }


def _policy_defaults(policy_name: str) -> Dict[str, float]:
    normalized = _normalize_policy_name(policy_name)
    if normalized == POLICY_RETENTION:
        return _retention_defaults()
    if normalized == POLICY_ALERTING:
        return _alerting_defaults()
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Unsupported policy name",
    )


def _normalize_policy_name(policy_name: str) -> str:
    normalized = policy_name.strip().upper()
    if normalized not in SUPPORTED_POLICIES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported policy name. Supported values: {', '.join(sorted(SUPPORTED_POLICIES))}",
        )
    return normalized


def _json_dumps(payload: Dict[str, float]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _json_loads(payload_json: str) -> Dict[str, float]:
    raw = json.loads(payload_json)
    if not isinstance(raw, dict):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Invalid stored policy payload",
        )
    return {str(key): float(value) for key, value in raw.items()}


def _validate_policy_payload(policy_name: str, updates: Dict[str, Any]) -> Dict[str, float]:
    if not updates:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Policy updates cannot be empty",
        )

    defaults = _policy_defaults(policy_name)
    candidate = dict(defaults)

    for key, value in updates.items():
        if key not in defaults:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported policy key for {policy_name}: {key}",
            )
        if not isinstance(value, (int, float)):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Policy value for {key} must be numeric",
            )
        if float(value) < 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Policy value for {key} must be non-negative",
            )
        candidate[key] = float(value)

    if policy_name == POLICY_RETENTION:
        if not candidate["min_days"] <= candidate["default_days"] <= candidate["max_days"]:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Retention policy must satisfy min_days <= default_days <= max_days",
            )
        if candidate["deletion_min_approvals"] < 1 or candidate["deletion_min_approvals"] > 5:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="deletion_min_approvals must be between 1 and 5",
            )
        if candidate["enforcement_batch_size"] < 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="enforcement_batch_size must be at least 1",
            )

    if policy_name == POLICY_ALERTING:
        if candidate["brute_force_threshold"] < 1 or candidate["mass_access_threshold"] < 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Alert thresholds must be at least 1",
            )
        if candidate["brute_force_window_minutes"] < 1 or candidate["mass_access_window_minutes"] < 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Alert windows must be at least 1 minute",
            )

    return candidate


def _apply_runtime_policy(policy_name: str, payload: Dict[str, float]) -> None:
    if policy_name == POLICY_RETENTION:
        security_config.RETENTION_POLICY_DEFAULT = int(payload["default_days"])
        security_config.RETENTION_POLICY_MIN = int(payload["min_days"])
        security_config.RETENTION_POLICY_MAX = int(payload["max_days"])
        security_config.RETENTION_ARCHIVE_GRACE_DAYS = int(payload["archive_grace_days"])
        security_config.RETENTION_ENFORCEMENT_BATCH_SIZE = int(payload["enforcement_batch_size"])
        security_config.EVIDENCE_DELETION_MIN_APPROVALS = int(payload["deletion_min_approvals"])
        return

    if policy_name == POLICY_ALERTING:
        security_config.BRUTE_FORCE_THRESHOLD = int(payload["brute_force_threshold"])
        security_config.BRUTE_FORCE_WINDOW_MINUTES = int(payload["brute_force_window_minutes"])
        security_config.MASS_ACCESS_THRESHOLD = int(payload["mass_access_threshold"])
        security_config.MASS_ACCESS_WINDOW_MINUTES = int(payload["mass_access_window_minutes"])

        try:
            from app.services import security_monitor  # lazy import to avoid circular dependency

            security_monitor.BRUTE_FORCE_THRESHOLD = int(payload["brute_force_threshold"])
            security_monitor.BRUTE_FORCE_WINDOW_MINUTES = int(payload["brute_force_window_minutes"])
            security_monitor.MASS_ACCESS_THRESHOLD = int(payload["mass_access_threshold"])
            security_monitor.MASS_ACCESS_WINDOW_MINUTES = int(payload["mass_access_window_minutes"])
        except Exception:
            # Runtime apply should not fail if monitor module has not been imported yet.
            pass


def _latest_version(db: Session, policy_name: str) -> Optional[SecurityPolicyVersion]:
    return db.query(SecurityPolicyVersion).filter(
        SecurityPolicyVersion.policy_name == policy_name
    ).order_by(SecurityPolicyVersion.version_number.desc()).first()


def hydrate_runtime_policies(db: Session) -> None:
    """Apply latest approved versions at runtime for all supported policies."""

    for policy_name in SUPPORTED_POLICIES:
        version = _latest_version(db, policy_name)
        if not version:
            continue
        _apply_runtime_policy(policy_name, _json_loads(version.policy_payload))


def get_active_policy(db: Session, policy_name: str) -> Dict[str, Any]:
    normalized = _normalize_policy_name(policy_name)
    version = _latest_version(db, normalized)

    if version:
        payload = _json_loads(version.policy_payload)
        _apply_runtime_policy(normalized, payload)
        return {
            "policy_name": normalized,
            "active_version": version.version_number,
            "source": "persisted",
            "payload": payload,
            "approved_at": version.approved_at,
            "approved_by": version.approved_by,
        }

    defaults = _policy_defaults(normalized)
    _apply_runtime_policy(normalized, defaults)
    return {
        "policy_name": normalized,
        "active_version": 0,
        "source": "defaults",
        "payload": defaults,
        "approved_at": None,
        "approved_by": None,
    }


def list_policy_versions(db: Session, policy_name: str) -> list[SecurityPolicyVersion]:
    normalized = _normalize_policy_name(policy_name)
    return db.query(SecurityPolicyVersion).filter(
        SecurityPolicyVersion.policy_name == normalized
    ).order_by(SecurityPolicyVersion.version_number.desc()).all()


def list_change_requests(
    db: Session,
    policy_name: str,
    status_filter: Optional[str] = None,
) -> list[SecurityPolicyChangeRequest]:
    normalized = _normalize_policy_name(policy_name)

    query = db.query(SecurityPolicyChangeRequest).filter(
        SecurityPolicyChangeRequest.policy_name == normalized
    )

    if status_filter:
        status_value = status_filter.strip().upper()
        if status_value not in {"PENDING", "APPROVED", "REJECTED"}:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="status_filter must be PENDING, APPROVED, or REJECTED",
            )
        query = query.filter(SecurityPolicyChangeRequest.status == status_value)

    return query.order_by(SecurityPolicyChangeRequest.requested_at.desc()).all()


def create_policy_change_request(
    db: Session,
    *,
    policy_name: str,
    requested_by: UUID,
    updates: Dict[str, Any],
    reason: str,
) -> SecurityPolicyChangeRequest:
    normalized = _normalize_policy_name(policy_name)
    if len(reason.strip()) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="reason must be at least 8 characters",
        )

    validated_payload = _validate_policy_payload(normalized, updates)

    request_record = SecurityPolicyChangeRequest(
        policy_name=normalized,
        proposed_payload=_json_dumps(validated_payload),
        reason=reason.strip(),
        status="PENDING",
        requested_by=requested_by,
        requested_at=datetime.utcnow(),
    )
    db.add(request_record)
    db.commit()
    db.refresh(request_record)
    return request_record


def _change_request_or_404(db: Session, request_id: UUID) -> SecurityPolicyChangeRequest:
    record = db.query(SecurityPolicyChangeRequest).filter(
        SecurityPolicyChangeRequest.id == request_id
    ).first()
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy change request not found",
        )
    return record


def approve_policy_change_request(
    db: Session,
    *,
    request_id: UUID,
    reviewed_by: UUID,
    review_note: Optional[str],
) -> Dict[str, Any]:
    request_record = _change_request_or_404(db, request_id)

    if request_record.status != "PENDING":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Only pending requests can be approved",
        )

    if request_record.requested_by == reviewed_by:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Request approver must be different from requester",
        )

    payload = _json_loads(request_record.proposed_payload)
    validated_payload = _validate_policy_payload(request_record.policy_name, payload)

    latest = _latest_version(db, request_record.policy_name)
    next_version = 1 if latest is None else latest.version_number + 1

    version = SecurityPolicyVersion(
        policy_name=request_record.policy_name,
        version_number=next_version,
        policy_payload=_json_dumps(validated_payload),
        change_request_id=request_record.id,
        approved_by=reviewed_by,
        approved_at=datetime.utcnow(),
        approval_note=review_note.strip() if review_note else None,
    )
    db.add(version)

    request_record.status = "APPROVED"
    request_record.reviewed_by = reviewed_by
    request_record.reviewed_at = datetime.utcnow()
    request_record.review_note = review_note.strip() if review_note else None

    db.commit()
    db.refresh(version)
    db.refresh(request_record)

    _apply_runtime_policy(request_record.policy_name, validated_payload)

    return {
        "request": request_record,
        "version": version,
        "payload": validated_payload,
    }


def reject_policy_change_request(
    db: Session,
    *,
    request_id: UUID,
    reviewed_by: UUID,
    review_note: Optional[str],
) -> SecurityPolicyChangeRequest:
    request_record = _change_request_or_404(db, request_id)

    if request_record.status != "PENDING":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Only pending requests can be rejected",
        )

    if request_record.requested_by == reviewed_by:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Request reviewer must be different from requester",
        )

    request_record.status = "REJECTED"
    request_record.reviewed_by = reviewed_by
    request_record.reviewed_at = datetime.utcnow()
    request_record.review_note = review_note.strip() if review_note else None

    db.commit()
    db.refresh(request_record)
    return request_record
