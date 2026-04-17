"""Continuous integrity monitoring worker and analytics services."""

import asyncio
from datetime import datetime, timedelta
from typing import Dict, Any, Optional, List

from sqlalchemy.orm import Session

from app.core.config import ENABLE_INTEGRITY_MONITOR, security_config
from app.db.models import IntegrityMonitorRun
from app.db.session import SessionLocal
from app.services.audit import log_audit_event
from app.services.integrity import (
    IntegrityStatus,
    select_evidence_for_bulk_verification,
    verify_evidence_integrity,
)
from app.services.security_monitor import AlertType, Severity, create_security_alert

_RUNTIME_STATE: Dict[str, Any] = {
    "running": False,
    "last_error": None,
    "last_run_by_profile": {},
}


def _policy(profile: str) -> Dict[str, Any]:
    profile_key = profile.upper()
    policies = security_config.INTEGRITY_MONITOR_POLICIES
    if profile_key not in policies:
        raise ValueError(f"Unknown monitor profile: {profile}")
    return policies[profile_key]


def _verify_with_retries(db: Session, evidence_id, retry_attempts: int) -> Dict[str, Any]:
    max_attempts = max(1, retry_attempts + 1)
    last_result = None

    for _ in range(max_attempts):
        last_result = verify_evidence_integrity(db, evidence_id)
        status_value = last_result.get("integrity_status")
        if status_value == IntegrityStatus.VALID:
            break

    return last_result or {
        "evidence_id": str(evidence_id),
        "integrity_status": "UNKNOWN",
        "verification_timestamp": datetime.utcnow(),
    }


def run_integrity_monitor_cycle(
    db: Session,
    profile: str = "STANDARD",
    triggered_by: str = "SCHEDULER",
) -> Dict[str, Any]:
    policy = _policy(profile)
    started_at = datetime.utcnow()

    run = IntegrityMonitorRun(
        profile=profile.upper(),
        triggered_by=triggered_by,
        status="RUNNING",
        started_at=started_at,
    )
    db.add(run)
    db.commit()
    db.refresh(run)

    status_counts = {
        "VALID": 0,
        "COMPROMISED": 0,
        "FILE_MISSING": 0,
        "DECRYPTION_FAILED": 0,
        "UNKNOWN": 0,
    }
    retry_count = 0

    try:
        selected = select_evidence_for_bulk_verification(
            db=db,
            profile_name=profile,
            max_items_override=policy["max_items"],
        )

        run.total_selected = len(selected)

        for evidence in selected:
            result = _verify_with_retries(db, evidence.id, retry_attempts=policy["retry_attempts"])
            status_value = result.get("integrity_status", "UNKNOWN")
            if status_value not in status_counts:
                status_value = "UNKNOWN"

            status_counts[status_value] += 1
            run.total_checked += 1
            retry_count += policy["retry_attempts"]

            if status_value != IntegrityStatus.VALID:
                severity = Severity.CRITICAL if status_value in {
                    IntegrityStatus.COMPROMISED,
                    IntegrityStatus.FILE_MISSING,
                } else Severity.HIGH
                create_security_alert(
                    db=db,
                    alert_type=AlertType.INTEGRITY_FAILURE,
                    severity=severity,
                    description=(
                        f"Integrity monitor detected {status_value} during scheduled run "
                        f"(profile={profile.upper()}, evidence_id={evidence.id})"
                    ),
                    user_id=evidence.uploaded_by,
                )

        run.valid_count = status_counts["VALID"]
        run.compromised_count = status_counts["COMPROMISED"]
        run.file_missing_count = status_counts["FILE_MISSING"]
        run.decryption_failed_count = status_counts["DECRYPTION_FAILED"]
        run.unknown_count = status_counts["UNKNOWN"]
        run.retry_count = retry_count
        run.status = "SUCCESS"
    except Exception as exc:
        run.status = "FAILED"
        run.error_details = str(exc)
        _RUNTIME_STATE["last_error"] = str(exc)
    finally:
        completed_at = datetime.utcnow()
        run.completed_at = completed_at
        run.duration_ms = int((completed_at - started_at).total_seconds() * 1000)
        db.commit()
        db.refresh(run)

    _RUNTIME_STATE["last_run_by_profile"][profile.upper()] = run.completed_at.isoformat() if run.completed_at else None

    log_audit_event(
        db=db,
        action="INTEGRITY_MONITOR_RUN",
        user_id=None,
        resource_type="INTEGRITY_MONITOR",
        resource_id=str(run.id),
        details=(
            f"profile={run.profile};status={run.status};selected={run.total_selected};"
            f"checked={run.total_checked};valid={run.valid_count};compromised={run.compromised_count};"
            f"file_missing={run.file_missing_count};decryption_failed={run.decryption_failed_count};"
            f"unknown={run.unknown_count};retries={run.retry_count};triggered_by={triggered_by}"
        ),
    )

    return {
        "run_id": str(run.id),
        "profile": run.profile,
        "status": run.status,
        "total_selected": run.total_selected,
        "total_checked": run.total_checked,
        "valid_count": run.valid_count,
        "compromised_count": run.compromised_count,
        "file_missing_count": run.file_missing_count,
        "decryption_failed_count": run.decryption_failed_count,
        "unknown_count": run.unknown_count,
        "retry_count": run.retry_count,
        "started_at": run.started_at,
        "completed_at": run.completed_at,
        "duration_ms": run.duration_ms,
        "error_details": run.error_details,
    }


def list_monitor_runs(
    db: Session,
    days: int = 7,
    profile: Optional[str] = None,
) -> List[IntegrityMonitorRun]:
    cutoff = datetime.utcnow() - timedelta(days=days)
    query = db.query(IntegrityMonitorRun).filter(IntegrityMonitorRun.started_at >= cutoff)
    if profile:
        query = query.filter(IntegrityMonitorRun.profile == profile.upper())
    return query.order_by(IntegrityMonitorRun.started_at.desc()).all()


def get_integrity_drift_trends(
    db: Session,
    days: int = 30,
    profile: Optional[str] = None,
) -> Dict[str, Any]:
    if days < 1:
        raise ValueError("days must be at least 1")

    runs = list_monitor_runs(db, days=days, profile=profile)
    by_day: Dict[str, Dict[str, float]] = {}

    for run in runs:
        day_key = run.started_at.date().isoformat()
        if day_key not in by_day:
            by_day[day_key] = {
                "runs": 0,
                "checked": 0,
                "valid": 0,
                "drift_failures": 0,
                "success_runs": 0,
            }

        row = by_day[day_key]
        row["runs"] += 1
        row["checked"] += run.total_checked
        row["valid"] += run.valid_count
        row["drift_failures"] += (
            run.compromised_count + run.file_missing_count + run.decryption_failed_count + run.unknown_count
        )
        if run.status == "SUCCESS":
            row["success_runs"] += 1

    points = []
    for day in sorted(by_day.keys()):
        row = by_day[day]
        drift_rate = (row["drift_failures"] / row["checked"] * 100.0) if row["checked"] else 0.0
        run_success_rate = (row["success_runs"] / row["runs"] * 100.0) if row["runs"] else 0.0
        points.append(
            {
                "day": day,
                "runs": int(row["runs"]),
                "checked": int(row["checked"]),
                "valid": int(row["valid"]),
                "drift_failures": int(row["drift_failures"]),
                "drift_rate": round(drift_rate, 2),
                "run_success_rate": round(run_success_rate, 2),
            }
        )

    total_runs = sum(point["runs"] for point in points)
    total_checked = sum(point["checked"] for point in points)
    total_drift_failures = sum(point["drift_failures"] for point in points)
    total_success_runs = sum(1 for run in runs if run.status == "SUCCESS")

    summary = {
        "total_runs": total_runs,
        "total_checked": total_checked,
        "total_drift_failures": total_drift_failures,
        "drift_rate": round((total_drift_failures / total_checked * 100.0), 2) if total_checked else 0.0,
        "run_success_rate": round((total_success_runs / total_runs * 100.0), 2) if total_runs else 0.0,
    }

    return {"points": points, "summary": summary}


class IntegrityMonitorWorker:
    def __init__(self):
        self._task: Optional[asyncio.Task] = None
        self._stop_event: Optional[asyncio.Event] = None

    async def start(self) -> None:
        if not ENABLE_INTEGRITY_MONITOR:
            _RUNTIME_STATE["running"] = False
            return

        if self._task and not self._task.done():
            return

        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._run_loop())
        _RUNTIME_STATE["running"] = True

    async def stop(self) -> None:
        if not self._task:
            _RUNTIME_STATE["running"] = False
            return

        if self._stop_event:
            self._stop_event.set()

        await self._task
        _RUNTIME_STATE["running"] = False

    async def _run_loop(self) -> None:
        while self._stop_event and not self._stop_event.is_set():
            try:
                await self._run_due_policies()
            except Exception as exc:
                _RUNTIME_STATE["last_error"] = str(exc)

            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=30)
            except asyncio.TimeoutError:
                continue

    async def _run_due_policies(self) -> None:
        now = datetime.utcnow()
        policies = security_config.INTEGRITY_MONITOR_POLICIES

        for profile, policy in policies.items():
            interval_minutes = int(policy["interval_minutes"])
            last_run_iso = _RUNTIME_STATE["last_run_by_profile"].get(profile)
            due = True
            if last_run_iso:
                last_run = datetime.fromisoformat(last_run_iso)
                due = (now - last_run) >= timedelta(minutes=interval_minutes)

            if not due:
                continue

            await asyncio.to_thread(self._run_profile_once, profile)

    @staticmethod
    def _run_profile_once(profile: str) -> None:
        db = SessionLocal()
        try:
            run_integrity_monitor_cycle(db=db, profile=profile, triggered_by="SCHEDULER")
        finally:
            db.close()


_worker = IntegrityMonitorWorker()


async def start_integrity_monitor_worker() -> None:
    await _worker.start()


async def stop_integrity_monitor_worker() -> None:
    await _worker.stop()


def get_integrity_monitor_runtime_state() -> Dict[str, Any]:
    return {
        "enabled": ENABLE_INTEGRITY_MONITOR,
        "running": _RUNTIME_STATE["running"],
        "last_error": _RUNTIME_STATE["last_error"],
        "last_run_by_profile": dict(_RUNTIME_STATE["last_run_by_profile"]),
        "policies": security_config.INTEGRITY_MONITOR_POLICIES,
    }
