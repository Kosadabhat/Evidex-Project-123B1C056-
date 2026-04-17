"""Insider threat risk scoring service with explainable, tunable analytics."""

from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional
from uuid import UUID

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.config import security_config
from app.db.models import AuditLog, RiskScore, SecurityAlert, User
from app.services.audit import log_audit_event

# Audit actions treated as potential high-volume export/download behavior.
DOWNLOAD_ACTIVITY_ACTIONS = [
    "EVIDENCE_DOWNLOADED",
    "REPORT_GENERATED",
    "SIGNED_CUSTODY_EXPORT_GENERATED",
    "CERTIFICATE_GENERATED",
    "DELETION_CERTIFICATE_GENERATED",
]

DEFAULT_RISK_POLICY: Dict[str, float] = {
    "low_threshold": float(security_config.RISK_SCORE_LOW_THRESHOLD),
    "medium_threshold": float(security_config.RISK_SCORE_MEDIUM_THRESHOLD),
    "high_threshold": float(security_config.RISK_SCORE_HIGH_THRESHOLD),
    "normal_evidence_views_24h": float(security_config.NORMAL_EVIDENCE_VIEWS_24H),
    "normal_verifications_24h": float(security_config.NORMAL_VERIFICATIONS_24H),
    "normal_case_access_24h": float(security_config.NORMAL_CASE_ACCESS_24H),
    "normal_failed_auths_24h": float(security_config.NORMAL_FAILED_AUTHS_24H),
    "normal_off_hours_actions_7d": float(security_config.NORMAL_OFF_HOURS_ACTIONS_7D),
    "normal_download_actions_24h": 8.0,
    "burst_access_threshold_1h": 12.0,
    "peer_deviation_multiplier": 2.0,
    "peer_minimum_population": 3.0,
    "weight_high_volume": 20.0,
    "weight_excessive_verifications": 15.0,
    "weight_unusual_hours": 10.0,
    "weight_failed_auths": 25.0,
    "weight_download_spike": 15.0,
    "weight_peer_deviation": 10.0,
    "weight_case_access_spike": 5.0,
    "weight_burst_access": 10.0,
    "confidence_base": 55.0,
}

_RUNTIME_RISK_POLICY: Dict[str, float] = dict(DEFAULT_RISK_POLICY)


def get_risk_policy() -> Dict[str, float]:
    """Return current runtime risk policy configuration."""

    return dict(_RUNTIME_RISK_POLICY)


def update_risk_policy(updates: Dict[str, Any]) -> Dict[str, float]:
    """Patch risk policy values at runtime with validation."""

    global _RUNTIME_RISK_POLICY

    if not updates:
        return get_risk_policy()

    candidate = dict(_RUNTIME_RISK_POLICY)
    for key, value in updates.items():
        if key not in DEFAULT_RISK_POLICY:
            raise ValueError(f"Unsupported risk policy key: {key}")
        if not isinstance(value, (int, float)):
            raise ValueError(f"Risk policy value for {key} must be numeric")
        if value < 0:
            raise ValueError(f"Risk policy value for {key} must be non-negative")
        candidate[key] = float(value)

    if not (candidate["low_threshold"] < candidate["medium_threshold"] < candidate["high_threshold"]):
        raise ValueError("Risk thresholds must satisfy low < medium < high")

    if candidate["peer_deviation_multiplier"] < 1.0:
        raise ValueError("peer_deviation_multiplier must be >= 1.0")

    if candidate["peer_minimum_population"] < 1.0:
        raise ValueError("peer_minimum_population must be >= 1")

    _RUNTIME_RISK_POLICY = candidate
    return get_risk_policy()

def get_or_create_risk_score(db: Session, user_id: UUID) -> RiskScore:
    """
    Get existing risk score or create new one
    
    Args:
        db: Database session
        user_id: User UUID
    
    Returns:
        RiskScore record
    """
    
    risk_score = db.query(RiskScore).filter(RiskScore.user_id == user_id).first()
    
    if not risk_score:
        risk_score = RiskScore(
            user_id=user_id,
            score=0.0,
            last_updated=datetime.utcnow()
        )
        db.add(risk_score)
        db.commit()
        db.refresh(risk_score)
    
    return risk_score


def _count_audit_events(db: Session, user_id: UUID, actions: List[str], since: datetime) -> int:
    return db.query(AuditLog).filter(
        AuditLog.user_id == user_id,
        AuditLog.action.in_(actions),
        AuditLog.timestamp >= since,
    ).count()


def _build_peer_group_context(db: Session, user_id: UUID, since_24h: datetime) -> Dict[str, float]:
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return {
            "peer_population": 0.0,
            "peer_avg_evidence_views_24h": 0.0,
            "peer_avg_download_actions_24h": 0.0,
            "peer_avg_verifications_24h": 0.0,
        }

    peer_ids = [
        peer.id
        for peer in db.query(User).filter(
            User.role == user.role,
            User.id != user.id,
            User.is_active == True,
        ).all()
    ]

    if not peer_ids:
        return {
            "peer_population": 0.0,
            "peer_avg_evidence_views_24h": 0.0,
            "peer_avg_download_actions_24h": 0.0,
            "peer_avg_verifications_24h": 0.0,
        }

    peer_population = float(len(peer_ids))

    peer_evidence_views = float(db.query(func.count(AuditLog.id)).filter(
        AuditLog.user_id.in_(peer_ids),
        AuditLog.action == "EVIDENCE_VIEWED",
        AuditLog.timestamp >= since_24h,
    ).scalar() or 0)

    peer_download_actions = float(db.query(func.count(AuditLog.id)).filter(
        AuditLog.user_id.in_(peer_ids),
        AuditLog.action.in_(DOWNLOAD_ACTIVITY_ACTIONS),
        AuditLog.timestamp >= since_24h,
    ).scalar() or 0)

    peer_verifications = float(db.query(func.count(AuditLog.id)).filter(
        AuditLog.user_id.in_(peer_ids),
        AuditLog.action == "EVIDENCE_VERIFIED",
        AuditLog.timestamp >= since_24h,
    ).scalar() or 0)

    return {
        "peer_population": peer_population,
        "peer_avg_evidence_views_24h": peer_evidence_views / peer_population,
        "peer_avg_download_actions_24h": peer_download_actions / peer_population,
        "peer_avg_verifications_24h": peer_verifications / peer_population,
    }


def _calculate_confidence_score(triggered_factors: int, peer_population: float, failed_auths_24h: int, policy: Dict[str, float]) -> float:
    confidence = policy["confidence_base"] + (triggered_factors * 8.0)

    if peer_population >= policy["peer_minimum_population"]:
        confidence += 5.0
    if failed_auths_24h > policy["normal_failed_auths_24h"]:
        confidence += 8.0

    return max(0.0, min(confidence, 99.0))


def _check_download_volume_alert(db: Session, user_id: UUID, username: str, download_actions_24h: int, policy: Dict[str, float]) -> None:
    if download_actions_24h <= policy["normal_download_actions_24h"]:
        return

    recent = db.query(SecurityAlert).filter(
        SecurityAlert.user_id == user_id,
        SecurityAlert.alert_type == "DOWNLOAD_VOLUME_SPIKE",
        SecurityAlert.created_at >= datetime.utcnow() - timedelta(hours=24),
        SecurityAlert.resolved == False,
    ).first()
    if recent:
        return

    db.add(
        SecurityAlert(
            user_id=user_id,
            alert_type="DOWNLOAD_VOLUME_SPIKE",
            severity="HIGH",
            description=(
                f"Download/export volume spike detected for user '{username}': "
                f"{download_actions_24h} actions in last 24h"
            ),
        )
    )
    db.commit()

def update_risk_score(db: Session, user_id: UUID) -> RiskScore:
    """
    Recalculate user risk score based on recent behavior
    
    Zero Trust Principle: Continuous behavioral verification.
    
    Scoring Logic (Rule-Based):
    1. High-volume evidence access (+20 points)
    2. Excessive verifications (+15 points)
    3. Off-hours activity (+10 points)
    4. Failed authentication attempts (+25 points)
    
    Args:
        db: Database session
        user_id: User UUID
    
    Returns:
        Updated RiskScore record
    """
    
    policy = get_risk_policy()
    risk_score = get_or_create_risk_score(db, user_id)
    
    # Time windows
    now = datetime.utcnow()
    window_24h = now - timedelta(hours=24)
    window_7d = now - timedelta(days=7)
    
    # Metric 1: Evidence views in last 24h
    evidence_views = _count_audit_events(db, user_id, ["EVIDENCE_VIEWED"], window_24h)
    
    risk_score.evidence_views_24h = evidence_views
    
    # Metric 2: Evidence verifications in last 24h
    verifications = _count_audit_events(db, user_id, ["EVIDENCE_VERIFIED"], window_24h)
    
    risk_score.evidence_verifications_24h = verifications
    
    # Metric 3: Case accesses in last 24h
    case_accesses = _count_audit_events(db, user_id, ["CASE_CREATED", "CASE_VIEWED", "CASE_UPDATED"], window_24h)
    
    risk_score.case_accesses_24h = case_accesses
    
    # Metric 4: Failed authentications in last 24h
    failed_auths = db.query(SecurityAlert).filter(
        SecurityAlert.user_id == user_id,
        SecurityAlert.alert_type == "BRUTE_FORCE",
        SecurityAlert.created_at >= window_24h
    ).count()
    
    risk_score.failed_auths_24h = failed_auths
    
    # Metric 5: Off-hours actions in last 7 days
    off_hours_actions = db.query(SecurityAlert).filter(
        SecurityAlert.user_id == user_id,
        SecurityAlert.alert_type == "OFF_HOURS_ACCESS",
        SecurityAlert.created_at >= window_7d
    ).count()
    
    risk_score.off_hours_actions_7d = off_hours_actions
    
    # Additional analytics for Module 10 hardening
    download_actions_24h = _count_audit_events(db, user_id, DOWNLOAD_ACTIVITY_ACTIONS, window_24h)
    evidence_views_1h = _count_audit_events(db, user_id, ["EVIDENCE_VIEWED"], now - timedelta(hours=1))
    peer_context = _build_peer_group_context(db, user_id, window_24h)

    # Calculate risk score
    score = 0.0
    triggered_factors = 0
    
    # High-volume access
    if evidence_views > policy["normal_evidence_views_24h"] * 2:
        score += policy["weight_high_volume"]
        risk_score.high_volume_access = True
        triggered_factors += 1
    else:
        risk_score.high_volume_access = False
    
    # Excessive verifications
    if verifications > policy["normal_verifications_24h"] * 3:
        score += policy["weight_excessive_verifications"]
        triggered_factors += 1

    if case_accesses > policy["normal_case_access_24h"] * 2:
        score += policy["weight_case_access_spike"]
        triggered_factors += 1
    
    # Unusual hours
    if off_hours_actions > policy["normal_off_hours_actions_7d"]:
        score += policy["weight_unusual_hours"]
        risk_score.unusual_hours = True
        triggered_factors += 1
    else:
        risk_score.unusual_hours = False
    
    # Failed authentications
    if failed_auths > policy["normal_failed_auths_24h"]:
        score += policy["weight_failed_auths"]
        risk_score.frequent_failures = True
        triggered_factors += 1
    else:
        risk_score.frequent_failures = False

    if download_actions_24h > policy["normal_download_actions_24h"]:
        score += policy["weight_download_spike"]
        triggered_factors += 1

    if evidence_views_1h > policy["burst_access_threshold_1h"]:
        score += policy["weight_burst_access"]
        triggered_factors += 1

    peer_population = peer_context["peer_population"]
    peer_avg_views = peer_context["peer_avg_evidence_views_24h"]
    if (
        peer_population >= policy["peer_minimum_population"]
        and evidence_views > max(1.0, peer_avg_views * policy["peer_deviation_multiplier"])
    ):
        score += policy["weight_peer_deviation"]
        triggered_factors += 1
    
    # Cap score at 100
    score = min(score, 100.0)
    
    risk_score.score = score
    risk_score.last_updated = now
    
    db.commit()
    db.refresh(risk_score)

    user = db.query(User).filter(User.id == user_id).first()
    username = user.username if user else "Unknown"
    _check_download_volume_alert(db, user_id, username, download_actions_24h, policy)
    
    # Generate alert if risk crossed threshold
    _check_risk_threshold_alerts(db, user_id, score, policy)
    
    return risk_score

def _check_risk_threshold_alerts(db: Session, user_id: UUID, score: float, policy: Dict[str, float]) -> None:
    """
    Generate alerts when risk score crosses thresholds
    
    Args:
        db: Database session
        user_id: User UUID
        score: Current risk score
    """
    
    # Get user info
    user = db.query(User).filter(User.id == user_id).first()
    username = user.username if user else "Unknown"
    
    if score >= policy["high_threshold"]:
        # Critical risk - immediate investigation
        alert = SecurityAlert(
            user_id=user_id,
            alert_type="HIGH_RISK_SCORE",
            severity="CRITICAL",
            description=f"User '{username}' has critical risk score: {score:.1f}/100. Immediate investigation recommended."
        )
        db.add(alert)
        
        # Log audit event
        log_audit_event(
            db=db,
            action="RISK_THRESHOLD_EXCEEDED",
            user_id=user_id,
            resource_type="RISK_SCORE",
            resource_id=str(user_id),
            details=f"Critical risk score: {score:.1f}"
        )
    
    elif score >= policy["medium_threshold"]:
        # High risk - review behavior
        # Only alert once per day to avoid spam
        recent_alert = db.query(SecurityAlert).filter(
            SecurityAlert.user_id == user_id,
            SecurityAlert.alert_type == "ELEVATED_RISK_SCORE",
            SecurityAlert.created_at >= datetime.utcnow() - timedelta(hours=24)
        ).first()
        
        if not recent_alert:
            alert = SecurityAlert(
                user_id=user_id,
                alert_type="ELEVATED_RISK_SCORE",
                severity="HIGH",
                description=f"User '{username}' has elevated risk score: {score:.1f}/100. Review user activity."
            )
            db.add(alert)
    
    db.commit()

def get_risk_score(db: Session, user_id: UUID) -> Optional[RiskScore]:
    """
    Get current risk score for user
    
    Args:
        db: Database session
        user_id: User UUID
    
    Returns:
        RiskScore or None
    """
    
    return db.query(RiskScore).filter(RiskScore.user_id == user_id).first()

def get_high_risk_users(db: Session, threshold: Optional[float] = None) -> List[RiskScore]:
    """
    Get all users with risk score above threshold
    
    Args:
        db: Database session
        threshold: Minimum risk score
    
    Returns:
        List of RiskScore records
    """
    
    effective_threshold = threshold if threshold is not None else get_risk_policy()["medium_threshold"]

    return db.query(RiskScore).filter(
        RiskScore.score >= effective_threshold
    ).order_by(RiskScore.score.desc()).all()

def explain_risk_score(db: Session, user_id: UUID) -> Dict:
    """
    Explain risk score with detailed breakdown
    
    Zero Trust Principle: Explainable security. Users should understand
    why they have a particular risk score.
    
    Args:
        db: Database session
        user_id: User UUID
    
    Returns:
        Dict with risk score explanation
    """
    
    risk_score = get_risk_score(db, user_id)
    
    policy = get_risk_policy()

    if not risk_score:
        return {
            "user_id": str(user_id),
            "score": 0.0,
            "level": "LOW",
            "last_updated": datetime.utcnow().isoformat(),
            "factors": [],
            "explanation": "No risk data available",
            "metrics": {
                "evidence_views_24h": 0.0,
                "evidence_verifications_24h": 0.0,
                "case_accesses_24h": 0.0,
                "failed_auths_24h": 0.0,
                "off_hours_actions_7d": 0.0,
                "download_actions_24h": 0.0,
                "evidence_views_1h": 0.0,
            },
            "peer_context": {
                "peer_population": 0.0,
                "peer_avg_evidence_views_24h": 0.0,
                "peer_avg_download_actions_24h": 0.0,
                "peer_avg_verifications_24h": 0.0,
                "user_to_peer_views_ratio": 0.0,
            },
            "confidence_score": 0.0,
            "policy_snapshot": {
                "low_threshold": policy["low_threshold"],
                "medium_threshold": policy["medium_threshold"],
                "high_threshold": policy["high_threshold"],
                "normal_download_actions_24h": policy["normal_download_actions_24h"],
                "peer_deviation_multiplier": policy["peer_deviation_multiplier"],
            },
        }
    
    # Determine risk level
    if risk_score.score >= policy["high_threshold"]:
        level = "CRITICAL"
    elif risk_score.score >= policy["medium_threshold"]:
        level = "HIGH"
    elif risk_score.score >= policy["low_threshold"]:
        level = "MEDIUM"
    else:
        level = "LOW"
    
    # Build explanation
    factors = []
    
    if risk_score.high_volume_access:
        factors.append(
            "High-volume evidence access: "
            f"{risk_score.evidence_views_24h} views in 24h "
            f"(normal: <{int(policy['normal_evidence_views_24h'])})"
        )
    
    if risk_score.evidence_verifications_24h > policy["normal_verifications_24h"] * 3:
        factors.append(
            "Excessive verifications: "
            f"{risk_score.evidence_verifications_24h} in 24h "
            f"(normal: <{int(policy['normal_verifications_24h'])})"
        )
    
    if risk_score.unusual_hours:
        factors.append(
            "Off-hours activity: "
            f"{risk_score.off_hours_actions_7d} actions in 7d "
            f"(normal: <{int(policy['normal_off_hours_actions_7d'])})"
        )
    
    if risk_score.frequent_failures:
        factors.append(
            "Failed authentications: "
            f"{risk_score.failed_auths_24h} in 24h "
            f"(normal: <{int(policy['normal_failed_auths_24h'])})"
        )

    since_24h = datetime.utcnow() - timedelta(hours=24)
    since_1h = datetime.utcnow() - timedelta(hours=1)
    download_actions_24h = _count_audit_events(db, user_id, DOWNLOAD_ACTIVITY_ACTIONS, since_24h)
    evidence_views_1h = _count_audit_events(db, user_id, ["EVIDENCE_VIEWED"], since_1h)
    if download_actions_24h > policy["normal_download_actions_24h"]:
        factors.append(
            "Download/export volume spike: "
            f"{download_actions_24h} actions in 24h "
            f"(normal: <={int(policy['normal_download_actions_24h'])})"
        )
    if evidence_views_1h > policy["burst_access_threshold_1h"]:
        factors.append(
            "Burst evidence access window: "
            f"{evidence_views_1h} views in 1h "
            f"(threshold: >{int(policy['burst_access_threshold_1h'])})"
        )

    peer_context = _build_peer_group_context(db, user_id, since_24h)
    peer_population = peer_context["peer_population"]
    peer_avg_views = peer_context["peer_avg_evidence_views_24h"]
    user_to_peer_views_ratio = (
        float(risk_score.evidence_views_24h) / peer_avg_views
        if peer_avg_views > 0
        else 0.0
    )
    if (
        peer_population >= policy["peer_minimum_population"]
        and risk_score.evidence_views_24h > max(1.0, peer_avg_views * policy["peer_deviation_multiplier"])
    ):
        factors.append(
            "Peer-group deviation: "
            f"user views ratio is {user_to_peer_views_ratio:.2f}x compared to role peers"
        )
    
    explanation = "; ".join(factors) if factors else "Normal behavior patterns"
    
    confidence_score = _calculate_confidence_score(
        triggered_factors=len(factors),
        peer_population=peer_population,
        failed_auths_24h=risk_score.failed_auths_24h,
        policy=policy,
    )

    return {
        "user_id": str(user_id),
        "score": risk_score.score,
        "level": level,
        "last_updated": risk_score.last_updated.isoformat(),
        "factors": factors,
        "explanation": explanation,
        "metrics": {
            "evidence_views_24h": float(risk_score.evidence_views_24h),
            "evidence_verifications_24h": float(risk_score.evidence_verifications_24h),
            "case_accesses_24h": float(risk_score.case_accesses_24h),
            "failed_auths_24h": float(risk_score.failed_auths_24h),
            "off_hours_actions_7d": float(risk_score.off_hours_actions_7d),
            "download_actions_24h": float(download_actions_24h),
            "evidence_views_1h": float(evidence_views_1h),
        },
        "peer_context": {
            "peer_population": float(peer_population),
            "peer_avg_evidence_views_24h": float(peer_avg_views),
            "peer_avg_download_actions_24h": float(peer_context["peer_avg_download_actions_24h"]),
            "peer_avg_verifications_24h": float(peer_context["peer_avg_verifications_24h"]),
            "user_to_peer_views_ratio": float(user_to_peer_views_ratio),
        },
        "confidence_score": confidence_score,
        "policy_snapshot": {
            "low_threshold": policy["low_threshold"],
            "medium_threshold": policy["medium_threshold"],
            "high_threshold": policy["high_threshold"],
            "normal_download_actions_24h": policy["normal_download_actions_24h"],
            "peer_deviation_multiplier": policy["peer_deviation_multiplier"],
        },
    }

def reset_risk_score(db: Session, user_id: UUID, reset_by_user_id: UUID) -> RiskScore:
    """
    Reset user risk score (admin only)
    
    Use case: After investigation or false positive 
    
    Args:
        db: Database session
        user_id: User to reset
        reset_by_user_id: Admin performing reset
    
    Returns:
        Reset RiskScore record
    """
    
    risk_score = get_or_create_risk_score(db, user_id)
    
    risk_score.score = 0.0
    risk_score.evidence_views_24h = 0
    risk_score.evidence_verifications_24h = 0
    risk_score.case_accesses_24h = 0
    risk_score.failed_auths_24h = 0
    risk_score.off_hours_actions_7d = 0
    risk_score.high_volume_access = False
    risk_score.unusual_hours = False
    risk_score.frequent_failures = False
    risk_score.last_updated = datetime.utcnow()
    
    db.commit()
    db.refresh(risk_score)
    
    # Log audit event
    log_audit_event(
        db=db,
        action="RISK_SCORE_RESET",
        user_id=reset_by_user_id,
        resource_type="RISK_SCORE",
        resource_id=str(user_id),
        details=f"Risk score reset for user {user_id}"
    )
    
    return risk_score
