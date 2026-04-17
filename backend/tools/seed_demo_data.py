"""Seed comprehensive demo data for client presentations.

This script is idempotent and focuses on creating/updating records that make
all major UI modules look populated: auth, evidence, cases, alerts, incidents,
reports, compliance, and security governance.

Run:
    python tools/seed_demo_data.py
"""

import hashlib
import json
from datetime import datetime, timedelta
from typing import Dict, Tuple

from app.core.config import MASTER_ENCRYPTION_KEY
from app.core.security import hash_password, hash_session_token
from app.db.models import (
    AuditLog,
    AuthenticationSession,
    Case,
    CaseAssignment,
    CaseCollaborationComment,
    CaseCollaborationTask,
    CaseEvidence,
    CaseNote,
    ComplianceControl,
    ComplianceControlMapping,
    CustodyLog,
    CustodyTransfer,
    Evidence,
    EvidenceDeletionApproval,
    EvidenceEncryptionKey,
    EvidenceHashRecord,
    EvidenceKeyDestructionProof,
    EvidenceProvenance,
    EvidenceSealApproval,
    EvidenceSealRecord,
    Incident,
    IncidentAssignment,
    IncidentEvent,
    IntegrityMonitorRun,
    KeyAccessAudit,
    KeyRecoveryEvent,
    LifecycleAutomationRun,
    MfaBackupCode,
    MfaCredential,
    PasswordHistory,
    QuarantineRecord,
    RiskScore,
    SecurityAlert,
    SecurityAlertIncidentLink,
    SecurityAlertRule,
    SecurityPolicyChangeRequest,
    SecurityPolicyVersion,
    TemporaryPrivilege,
    TokenRevocation,
    User,
    UserSessionPolicy,
)
from app.db.session import SessionLocal
from app.services.audit import log_audit_event
from app.services.compliance import seed_default_controls
from app.services.case_collaboration import (
    build_case_comment_payload,
    build_case_note_payload,
    sign_case_comment_payload,
    sign_case_note_payload,
)
from app.services.crypto import compute_sha256, encrypt_file
from app.services.custody import log_custody_event
from app.services.custody_signing import get_public_key_b64, get_signing_key_id, sign_payload
from app.services.storage import save_encrypted_file, save_quarantined_file

DEMO_PASSWORD = "Demo@12345"


def _ensure_row(db, model, filters: Dict, create_values: Dict, update_values: Dict = None):
    row = db.query(model).filter_by(**filters).first()
    created = False
    if not row:
        row = model(**{**filters, **create_values})
        db.add(row)
        db.flush()
        created = True
    if update_values:
        for key, value in update_values.items():
            setattr(row, key, value)
    return row, created


def _hash_code(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _dt(days: int = 0, hours: int = 0) -> datetime:
    return datetime.utcnow() - timedelta(days=days, hours=hours)


def _ensure_user(db, username: str, email: str, role: str) -> Tuple[User, bool]:
    password_hash = hash_password(DEMO_PASSWORD)
    user, created = _ensure_row(
        db,
        User,
        {"username": username},
        {
            "email": email,
            "password_hash": password_hash,
            "role": role,
            "is_active": True,
            "created_at": _dt(days=120),
        },
        {
            "email": email,
            "role": role,
            "is_active": True,
            "password_hash": password_hash,
        },
    )

    hist_exists = db.query(PasswordHistory).filter(PasswordHistory.user_id == user.id).first()
    if not hist_exists:
        db.add(
            PasswordHistory(
                user_id=user.id,
                password_hash=user.password_hash,
                created_at=_dt(days=20),
            )
        )
    return user, created


def _ensure_demo_evidence(db, uploaded_by: User, filename: str, file_type: str, payload: bytes, status: str, days_old: int):
    sha256_hash = compute_sha256(payload)
    evidence = db.query(Evidence).filter(Evidence.sha256_hash == sha256_hash).first()

    if not evidence:
        evidence = Evidence(
            filename=filename,
            file_type=file_type,
            file_size=len(payload),
            sha256_hash=sha256_hash,
            encrypted=True,
            uploaded_by=uploaded_by.id,
            created_at=_dt(days=days_old),
            storage_path="",
            status=status,
            status_updated_at=_dt(days=max(days_old - 1, 0)),
            retention_until=datetime.utcnow() + timedelta(days=365 * 5),
        )
        db.add(evidence)
        db.flush()

    encrypted_payload = encrypt_file(payload, MASTER_ENCRYPTION_KEY)
    storage_path = save_encrypted_file(evidence.id, encrypted_payload)

    evidence.filename = filename
    evidence.file_type = file_type
    evidence.file_size = len(payload)
    evidence.uploaded_by = uploaded_by.id
    evidence.storage_path = storage_path
    evidence.status = status
    evidence.status_updated_at = datetime.utcnow()

    _ensure_row(
        db,
        EvidenceHashRecord,
        {"evidence_id": evidence.id, "algorithm_id": "sha256_v1"},
        {
            "hash_value": sha256_hash,
            "created_at": evidence.created_at,
        },
        {"hash_value": sha256_hash},
    )
    _ensure_row(
        db,
        EvidenceHashRecord,
        {"evidence_id": evidence.id, "algorithm_id": "sha512_v2"},
        {
            "hash_value": hashlib.sha512(payload).hexdigest(),
            "created_at": evidence.created_at,
        },
        {"hash_value": hashlib.sha512(payload).hexdigest()},
    )

    _ensure_row(
        db,
        EvidenceProvenance,
        {"evidence_id": evidence.id},
        {
            "source_system": "SIEM",
            "source_reference": f"SRC-{filename.upper().replace('.', '-')}",
            "acquisition_method": "Forensic Export",
            "collector_name": uploaded_by.username,
            "collected_at": evidence.created_at,
            "chain_notes": "Collected and encrypted for demo workflow",
            "created_at": evidence.created_at,
        },
        {
            "collector_name": uploaded_by.username,
            "collected_at": evidence.created_at,
        },
    )

    _ensure_row(
        db,
        EvidenceEncryptionKey,
        {"evidence_id": evidence.id},
        {
            "wrapped_data_key": f"demo-wrapped-key-{evidence.id}",
            "wrapping_key_id": "evidex-master-key-v1",
            "algorithm": "AES-256-GCM",
            "version": 1,
            "created_at": evidence.created_at,
        },
        {
            "wrapped_data_key": f"demo-wrapped-key-{evidence.id}",
            "wrapping_key_id": "evidex-master-key-v1",
        },
    )

    _ensure_row(
        db,
        KeyAccessAudit,
        {
            "evidence_id": evidence.id,
            "user_id": uploaded_by.id,
            "wrapping_key_id": "evidex-master-key-v1",
            "action": "DEK_WRAPPED_INITIAL_UPLOAD",
        },
        {
            "success": True,
            "details": "Demo data seed key wrapping audit",
            "created_at": datetime.utcnow(),
        },
    )

    payload_json = {
        "evidence_id": str(evidence.id),
        "filename": evidence.filename,
        "sha256_hash": evidence.sha256_hash,
        "uploaded_by": str(evidence.uploaded_by),
    }
    payload_signature = sign_payload(payload_json)

    _ensure_row(
        db,
        EvidenceSealRecord,
        {"evidence_id": evidence.id},
        {
            "payload_json": json.dumps(payload_json, sort_keys=True),
            "payload_signature": payload_signature,
            "signature_key_id": get_signing_key_id(),
            "public_key": get_public_key_b64(),
            "signed_by": uploaded_by.id,
            "signed_at": datetime.utcnow(),
            "sealed": status == "SEALED",
            "sealed_at": datetime.utcnow() if status == "SEALED" else None,
            "sealed_by": uploaded_by.id if status == "SEALED" else None,
            "last_verified_at": datetime.utcnow(),
            "last_verification_valid": True,
            "last_verification_reason": "Demo seeded signature",
            "created_at": datetime.utcnow(),
            "updated_at": datetime.utcnow(),
        },
        {
            "payload_json": json.dumps(payload_json, sort_keys=True),
            "payload_signature": payload_signature,
            "signed_by": uploaded_by.id,
            "sealed": status == "SEALED",
            "sealed_at": datetime.utcnow() if status == "SEALED" else None,
            "sealed_by": uploaded_by.id if status == "SEALED" else None,
            "updated_at": datetime.utcnow(),
        },
    )

    return evidence


def seed_demo_data() -> None:
    db = SessionLocal()
    try:
        created_counts = {
            "users": 0,
            "evidence": 0,
            "cases": 0,
            "alerts": 0,
            "incidents": 0,
            "controls": 0,
        }

        # Users and credentials for presentation
        admin, created = _ensure_user(db, "admin_demo", "admin.demo@evidex.local", "admin")
        created_counts["users"] += int(created)
        inv1, created = _ensure_user(db, "investigator_anna", "anna.investigator@evidex.local", "investigator")
        created_counts["users"] += int(created)
        inv2, created = _ensure_user(db, "investigator_rahul", "rahul.investigator@evidex.local", "investigator")
        created_counts["users"] += int(created)
        auditor, created = _ensure_user(db, "auditor_demo", "auditor.demo@evidex.local", "auditor")
        created_counts["users"] += int(created)
        compliance, created = _ensure_user(db, "compliance_demo", "compliance.demo@evidex.local", "compliance_officer")
        created_counts["users"] += int(created)

        # Authentication and MFA metadata
        _ensure_row(
            db,
            MfaCredential,
            {"user_id": admin.id},
            {
                "secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
                "enabled": True,
                "created_at": _dt(days=30),
                "updated_at": _dt(days=1),
                "enabled_at": _dt(days=29),
                "last_verified_at": _dt(days=1),
            },
            {
                "enabled": True,
                "updated_at": datetime.utcnow(),
                "enabled_at": _dt(days=29),
            },
        )
        _ensure_row(
            db,
            MfaCredential,
            {"user_id": auditor.id},
            {
                "secret": "NB2W45DFOIZA====NB2W45DFOIZA====",
                "enabled": False,
                "created_at": _dt(days=10),
                "updated_at": _dt(days=1),
            },
            {"enabled": False, "updated_at": datetime.utcnow()},
        )

        backup_codes = ["A1B2C3D4", "B2C3D4E5", "C3D4E5F6"]
        for idx, code in enumerate(backup_codes):
            _ensure_row(
                db,
                MfaBackupCode,
                {"user_id": admin.id, "code_hash": _hash_code(code)},
                {
                    "created_at": _dt(days=5),
                    "used_at": _dt(days=1) if idx == 0 else None,
                },
            )

        for user in [admin, inv1, inv2, auditor, compliance]:
            _ensure_row(
                db,
                AuthenticationSession,
                {"session_token": f"demo-session-{user.username}"},
                {
                    "user_id": user.id,
                    "authenticated_at": _dt(hours=2),
                    "ip_address": "127.0.0.1",
                    "user_agent": "EVIDEX Demo Seeder",
                    "fresh": True,
                },
            )

        _ensure_row(
            db,
            TokenRevocation,
            {"token_hash": hash_session_token("demo-revoked-token")},
            {
                "user_id": inv1.id,
                "reason": "USER_LOGOUT",
                "revoked_at": _dt(days=1),
            },
        )

        _ensure_row(
            db,
            UserSessionPolicy,
            {"user_id": auditor.id},
            {
                "revoke_before": _dt(days=2),
                "updated_at": _dt(days=2),
            },
            {"revoke_before": _dt(days=2), "updated_at": datetime.utcnow()},
        )

        # Evidence dataset
        evidence_specs = [
            (
                inv1,
                "mailbox_export_case_alpha.txt",
                "text/plain",
                b"From: suspicious@domain.tld\nSubject: Demo phishing sample\n",
                "ACTIVE",
                12,
            ),
            (
                inv1,
                "firewall_alert_bundle.csv",
                "text/csv",
                b"timestamp,src_ip,dst_ip,action\n2026-04-13,10.1.2.3,172.16.1.1,deny\n",
                "SEALED",
                10,
            ),
            (
                inv2,
                "endpoint_snapshot_A.png",
                "image/png",
                b"\x89PNG\r\n\x1a\nDEMOIMAGECONTENT-A",
                "ACTIVE",
                8,
            ),
            (
                inv2,
                "identity_access_review.pdf",
                "application/pdf",
                b"%PDF-1.4\n% demo pdf bytes for evidex presentation\n",
                "LEGAL_HOLD",
                6,
            ),
            (
                admin,
                "archived_case_artifact.zip",
                "application/zip",
                b"PK\x03\x04DEMOARCHIVECONTENT",
                "ARCHIVED",
                20,
            ),
        ]

        evidence_by_name = {}
        for uploaded_by, filename, file_type, payload, status, days_old in evidence_specs:
            before = db.query(Evidence).count()
            evidence = _ensure_demo_evidence(db, uploaded_by, filename, file_type, payload, status, days_old)
            after = db.query(Evidence).count()
            if after > before:
                created_counts["evidence"] += 1
            evidence_by_name[filename] = evidence

        sealed_target = evidence_by_name["firewall_alert_bundle.csv"]
        seal_approval_payload = {
            "evidence_id": str(sealed_target.id),
            "filename": sealed_target.filename,
            "sha256_hash": sealed_target.sha256_hash,
            "uploaded_by": str(sealed_target.uploaded_by),
        }
        _ensure_row(
            db,
            EvidenceSealApproval,
            {"evidence_id": sealed_target.id, "signer_id": admin.id},
            {
                "signer_role": "admin",
                "payload_signature": sign_payload(seal_approval_payload),
                "signature_key_id": get_signing_key_id(),
                "public_key": get_public_key_b64(),
                "signed_at": _dt(days=9),
                "signature_valid": True,
                "verification_reason": "Demo co-signature valid",
            },
            {
                "signature_valid": True,
                "verification_reason": "Demo co-signature valid",
            },
        )

        # Quarantine record with stored encrypted sample
        quarantine_payload = b"MALWARE_TEST_SIGNATURE_DEMO_PAYLOAD"
        quarantine_hash = compute_sha256(quarantine_payload)
        quarantine = db.query(QuarantineRecord).filter(QuarantineRecord.sha256_hash == quarantine_hash).first()
        if not quarantine:
            quarantine = QuarantineRecord(
                original_filename="suspicious_macro_invoice.doc",
                file_type="application/msword",
                file_size=len(quarantine_payload),
                sha256_hash=quarantine_hash,
                severity="HIGH",
                reason="Signature-based malware indicator matched: DEMO.MACRO.PAYLOAD",
                status="QUARANTINED",
                storage_path="",
                uploaded_by=inv1.id,
                created_at=_dt(days=4),
            )
            db.add(quarantine)
            db.flush()
        quarantine_path = save_quarantined_file(quarantine.id, encrypt_file(quarantine_payload, MASTER_ENCRYPTION_KEY))
        quarantine.storage_path = quarantine_path

        # Cases and collaboration workflow
        case_alpha, created = _ensure_row(
            db,
            Case,
            {"title": "Case Alpha - Phishing Lateral Movement"},
            {
                "description": "Investigate phishing entry point and lateral movement timeline.",
                "status": "OPEN",
                "created_by": admin.id,
                "created_at": _dt(days=11),
            },
            {
                "description": "Investigate phishing entry point and lateral movement timeline.",
                "status": "OPEN",
                "created_by": admin.id,
            },
        )
        created_counts["cases"] += int(created)

        case_beta, created = _ensure_row(
            db,
            Case,
            {"title": "Case Beta - Unauthorized Data Export"},
            {
                "description": "Review suspicious export and custody history for evidence package.",
                "status": "CLOSED",
                "created_by": admin.id,
                "created_at": _dt(days=18),
            },
            {
                "description": "Review suspicious export and custody history for evidence package.",
                "status": "CLOSED",
                "created_by": admin.id,
            },
        )
        created_counts["cases"] += int(created)

        case_gamma, created = _ensure_row(
            db,
            Case,
            {"title": "Case Gamma - Legacy Archive Validation"},
            {
                "description": "Validate historical archive integrity and retention controls.",
                "status": "ARCHIVED",
                "created_by": admin.id,
                "created_at": _dt(days=40),
            },
            {
                "description": "Validate historical archive integrity and retention controls.",
                "status": "ARCHIVED",
                "created_by": admin.id,
            },
        )
        created_counts["cases"] += int(created)

        for case_obj, investigator in [(case_alpha, inv1), (case_alpha, inv2), (case_beta, inv2)]:
            _ensure_row(
                db,
                CaseAssignment,
                {"case_id": case_obj.id, "investigator_id": investigator.id},
                {"assigned_at": _dt(days=9)},
            )

        case_evidence_links = [
            (case_alpha, evidence_by_name["mailbox_export_case_alpha.txt"]),
            (case_alpha, evidence_by_name["firewall_alert_bundle.csv"]),
            (case_alpha, evidence_by_name["endpoint_snapshot_A.png"]),
            (case_beta, evidence_by_name["identity_access_review.pdf"]),
            (case_gamma, evidence_by_name["archived_case_artifact.zip"]),
        ]
        for case_obj, evidence in case_evidence_links:
            _ensure_row(
                db,
                CaseEvidence,
                {"case_id": case_obj.id, "evidence_id": evidence.id},
                {"linked_at": _dt(days=7), "linked_by": admin.id},
            )

        # Signed case notes and comments
        note_text = "Initial triage indicates credential phishing vector."
        note_created_at = _dt(days=8)
        note_payload = build_case_note_payload(
            case_id=str(case_alpha.id),
            author_id=str(inv1.id),
            note=note_text,
            note_type="GENERAL",
            created_at=note_created_at,
        )
        note_signature = sign_case_note_payload(note_payload)
        _ensure_row(
            db,
            CaseNote,
            {"case_id": case_alpha.id, "note": note_text},
            {
                "author_id": inv1.id,
                "signature": note_signature["signature"],
                "signature_key_id": note_signature["signature_key_id"],
                "note_type": "GENERAL",
                "created_at": note_created_at,
            },
            {
                "author_id": inv1.id,
                "signature": note_signature["signature"],
                "signature_key_id": note_signature["signature_key_id"],
                "note_type": "GENERAL",
                "created_at": note_created_at,
            },
        )

        comment_text = "Cross-check with VPN logs completed."
        comment_created_at = _dt(days=7)
        comment_payload = build_case_comment_payload(
            case_id=str(case_alpha.id),
            author_id=str(inv2.id),
            comment=comment_text,
            created_at=comment_created_at,
        )
        comment_signature = sign_case_comment_payload(comment_payload)
        _ensure_row(
            db,
            CaseCollaborationComment,
            {"case_id": case_alpha.id, "comment": comment_text},
            {
                "author_id": inv2.id,
                "signature": comment_signature["signature"],
                "signature_key_id": comment_signature["signature_key_id"],
                "created_at": comment_created_at,
            },
            {
                "author_id": inv2.id,
                "signature": comment_signature["signature"],
                "signature_key_id": comment_signature["signature_key_id"],
                "created_at": comment_created_at,
            },
        )

        # Normalize seeded signatures against persisted row payload to avoid drift.
        seeded_notes = db.query(CaseNote).all()
        for seeded_note in seeded_notes:
            normalized_note_payload = build_case_note_payload(
                case_id=str(seeded_note.case_id),
                author_id=str(seeded_note.author_id),
                note=seeded_note.note,
                note_type=seeded_note.note_type,
                created_at=seeded_note.created_at,
            )
            normalized_note_signature = sign_case_note_payload(normalized_note_payload)
            seeded_note.signature = normalized_note_signature["signature"]
            seeded_note.signature_key_id = normalized_note_signature["signature_key_id"]

        seeded_comments = db.query(CaseCollaborationComment).all()
        for seeded_comment in seeded_comments:
            normalized_comment_payload = build_case_comment_payload(
                case_id=str(seeded_comment.case_id),
                author_id=str(seeded_comment.author_id),
                comment=seeded_comment.comment,
                created_at=seeded_comment.created_at,
            )
            normalized_comment_signature = sign_case_comment_payload(normalized_comment_payload)
            seeded_comment.signature = normalized_comment_signature["signature"]
            seeded_comment.signature_key_id = normalized_comment_signature["signature_key_id"]

        task_rows = [
            ("Correlate mailbox and firewall logs", "IN_PROGRESS", inv1.id, inv2.id, 2),
            ("Prepare legal hold attestation", "OPEN", admin.id, compliance.id, 4),
            ("Finalize executive summary", "DONE", inv2.id, auditor.id, -1),
        ]
        for title, status, created_by, assigned_to, due_delta in task_rows:
            due_at = datetime.utcnow() + timedelta(days=due_delta)
            completed_at = datetime.utcnow() if status == "DONE" else None
            _ensure_row(
                db,
                CaseCollaborationTask,
                {"case_id": case_alpha.id, "title": title},
                {
                    "created_by": created_by,
                    "assigned_to": assigned_to,
                    "description": f"Demo task: {title}",
                    "status": status,
                    "due_at": due_at,
                    "created_at": _dt(days=5),
                    "completed_at": completed_at,
                },
                {
                    "status": status,
                    "assigned_to": assigned_to,
                    "due_at": due_at,
                    "completed_at": completed_at,
                },
            )

        # Custody and lifecycle records
        for evidence in evidence_by_name.values():
            existing_upload = db.query(CustodyLog).filter(
                CustodyLog.evidence_id == evidence.id,
                CustodyLog.action == "UPLOAD",
            ).first()
            if not existing_upload:
                log_custody_event(db=db, evidence_id=evidence.id, action="UPLOAD", performed_by=evidence.uploaded_by)

            existing_verify = db.query(CustodyLog).filter(
                CustodyLog.evidence_id == evidence.id,
                CustodyLog.action == "VERIFY",
            ).first()
            if not existing_verify:
                log_custody_event(db=db, evidence_id=evidence.id, action="VERIFY", performed_by=auditor.id)

        transfer_target = evidence_by_name["endpoint_snapshot_A.png"]
        _ensure_row(
            db,
            CustodyTransfer,
            {"evidence_id": transfer_target.id, "requested_by": inv1.id, "requested_to": inv2.id},
            {
                "status": "ACCEPTED",
                "reason": "Escalation for deep endpoint analysis",
                "requested_at": _dt(days=3),
                "responded_at": _dt(days=2),
                "responded_by": inv2.id,
                "response_notes": "Ownership accepted",
            },
            {
                "status": "ACCEPTED",
                "responded_at": _dt(days=2),
                "responded_by": inv2.id,
            },
        )

        key_recovery_evidence = evidence_by_name["identity_access_review.pdf"]
        _ensure_row(
            db,
            KeyRecoveryEvent,
            {"ticket_reference": "INC-TICKET-KEYREC-001"},
            {
                "evidence_id": key_recovery_evidence.id,
                "requested_by": admin.id,
                "reason": "Demo break-glass recovery validation",
                "status": "EXECUTED",
                "recovery_method": "LOCAL_KMS_FALLBACK",
                "key_id_before": "evidex-master-key-v1",
                "key_id_after": "evidex-master-key-v1",
                "version_before": 1,
                "version_after": 1,
                "details": "Recovery succeeded in sandbox mode",
                "created_at": _dt(days=2),
                "executed_at": _dt(days=2),
            },
        )

        deletion_candidate = evidence_by_name["archived_case_artifact.zip"]
        for approver in [admin, compliance]:
            _ensure_row(
                db,
                EvidenceDeletionApproval,
                {"evidence_id": deletion_candidate.id, "approved_by": approver.id},
                {
                    "reason": "Retention period reached in demo scenario",
                    "approved_at": _dt(days=1),
                },
            )

        _ensure_row(
            db,
            EvidenceKeyDestructionProof,
            {"evidence_id": deletion_candidate.id},
            {
                "destroyed_by": admin.id,
                "wrapping_key_id": "evidex-master-key-v1",
                "key_version": 1,
                "proof_hash": _hash_code(f"destroy-proof-{deletion_candidate.id}"),
                "details": "Demo key destruction evidence",
                "destroyed_at": _dt(days=1),
            },
            {
                "details": "Demo key destruction evidence",
                "destroyed_at": _dt(days=1),
            },
        )

        _ensure_row(
            db,
            LifecycleAutomationRun,
            {"triggered_by": "SCHEDULER", "dry_run": False, "total_due": 3},
            {
                "actor_id": admin.id,
                "status": "SUCCESS",
                "archived_count": 2,
                "skipped_count": 1,
                "details": "Nightly retention automation demo run",
                "started_at": _dt(days=1, hours=5),
                "completed_at": _dt(days=1, hours=5) + timedelta(minutes=3),
            },
        )

        _ensure_row(
            db,
            IntegrityMonitorRun,
            {"profile": "STANDARD", "triggered_by": "SCHEDULER", "status": "SUCCESS", "started_at": _dt(days=1, hours=4)},
            {
                "completed_at": _dt(days=1, hours=4) + timedelta(minutes=2),
                "duration_ms": 120000,
                "total_selected": 5,
                "total_checked": 5,
                "valid_count": 5,
                "compromised_count": 0,
                "file_missing_count": 0,
                "decryption_failed_count": 0,
                "unknown_count": 0,
                "retry_count": 0,
            },
        )

        # Alerts and incidents
        alerts_data = [
            (inv1.id, "BRUTE_FORCE", "HIGH", "Repeated failed authentication attempts detected", False),
            (inv2.id, "MASS_EVIDENCE_ACCESS", "MEDIUM", "High-volume evidence reads outside baseline", False),
            (auditor.id, "INTEGRITY_DRIFT", "CRITICAL", "Integrity verification mismatch on monitored asset", True),
        ]
        alerts = []
        for user_id, alert_type, severity, description, resolved in alerts_data:
            alert, created = _ensure_row(
                db,
                SecurityAlert,
                {"alert_type": alert_type, "description": description},
                {
                    "user_id": user_id,
                    "severity": severity,
                    "created_at": _dt(days=2),
                    "resolved": resolved,
                    "resolved_at": _dt(days=1) if resolved else None,
                },
                {
                    "severity": severity,
                    "resolved": resolved,
                    "resolved_at": _dt(days=1) if resolved else None,
                },
            )
            created_counts["alerts"] += int(created)
            alerts.append(alert)

        _ensure_row(
            db,
            SecurityAlertRule,
            {"name": "Off-hours evidence surge"},
            {
                "description": "Escalate when off-hours evidence accesses spike.",
                "alert_type": "MASS_EVIDENCE_ACCESS",
                "severity": "MEDIUM",
                "keyword": "off-hours",
                "min_occurrences": 3,
                "window_minutes": 30,
                "escalate_severity": "HIGH",
                "enabled": True,
                "created_by": admin.id,
                "created_at": _dt(days=15),
                "updated_at": _dt(days=2),
            },
            {"enabled": True, "updated_at": datetime.utcnow()},
        )

        _ensure_row(
            db,
            SecurityAlertRule,
            {"name": "Integrity mismatch immediate escalation"},
            {
                "description": "Escalate integrity mismatches to critical incidents.",
                "alert_type": "INTEGRITY_DRIFT",
                "severity": "CRITICAL",
                "keyword": "mismatch",
                "min_occurrences": 1,
                "window_minutes": 15,
                "escalate_severity": "CRITICAL",
                "enabled": True,
                "created_by": admin.id,
                "created_at": _dt(days=15),
                "updated_at": _dt(days=2),
            },
            {"enabled": True, "updated_at": datetime.utcnow()},
        )

        incident1, created = _ensure_row(
            db,
            Incident,
            {"incident_reference": "INC-2026-0001"},
            {
                "title": "Credential compromise investigation",
                "description": "Investigate phishing credential theft and privileged access attempts.",
                "severity": "HIGH",
                "status": "INVESTIGATING",
                "source_alert_id": alerts[0].id,
                "created_by": admin.id,
                "assigned_to": inv1.id,
                "auto_generated": False,
                "created_at": _dt(days=2),
                "updated_at": _dt(days=1),
            },
            {
                "status": "INVESTIGATING",
                "assigned_to": inv1.id,
                "updated_at": datetime.utcnow(),
            },
        )
        created_counts["incidents"] += int(created)

        incident2, created = _ensure_row(
            db,
            Incident,
            {"incident_reference": "INC-2026-0002"},
            {
                "title": "Integrity drift containment",
                "description": "Contain and verify evidence integrity anomalies.",
                "severity": "CRITICAL",
                "status": "CONTAINED",
                "source_alert_id": alerts[2].id,
                "created_by": admin.id,
                "assigned_to": inv2.id,
                "auto_generated": True,
                "created_at": _dt(days=3),
                "updated_at": _dt(days=1),
            },
            {
                "status": "CONTAINED",
                "assigned_to": inv2.id,
                "updated_at": datetime.utcnow(),
            },
        )
        created_counts["incidents"] += int(created)

        _ensure_row(
            db,
            IncidentAssignment,
            {"incident_id": incident1.id, "assigned_to": inv1.id},
            {
                "assigned_by": admin.id,
                "assigned_at": _dt(days=2),
                "notes": "Primary responder assignment",
            },
        )
        _ensure_row(
            db,
            IncidentAssignment,
            {"incident_id": incident2.id, "assigned_to": inv2.id},
            {
                "assigned_by": admin.id,
                "assigned_at": _dt(days=3),
                "notes": "Containment lead assignment",
            },
        )

        for incident, actor, event_type, notes in [
            (incident1, admin, "CREATED", "Incident opened from security triage"),
            (incident1, inv1, "STATUS_UPDATED", "Set to investigating after evidence correlation"),
            (incident2, admin, "CREATED", "Auto-generated from critical integrity alert"),
        ]:
            payload = {
                "incident_id": str(incident.id),
                "event_type": event_type,
                "actor_id": str(actor.id),
                "notes": notes,
            }
            _ensure_row(
                db,
                IncidentEvent,
                {"incident_id": incident.id, "event_type": event_type, "notes": notes},
                {
                    "actor_id": actor.id,
                    "signature": sign_payload(payload),
                    "signature_key_id": get_signing_key_id(),
                    "created_at": _dt(days=2),
                },
            )

        _ensure_row(
            db,
            SecurityAlertIncidentLink,
            {"alert_id": alerts[0].id},
            {
                "incident_reference": incident1.incident_reference,
                "incident_status": incident1.status,
                "linked_by": admin.id,
                "linked_at": _dt(days=2),
                "notes": "Linked by SOC lead",
                "updated_at": _dt(days=1),
            },
            {
                "incident_reference": incident1.incident_reference,
                "incident_status": incident1.status,
                "updated_at": datetime.utcnow(),
            },
        )

        # Zero trust and risk scoring
        _ensure_row(
            db,
            TemporaryPrivilege,
            {"user_id": inv1.id, "elevated_role": "TEMP_AUDITOR", "granted_by": admin.id},
            {
                "granted_at": _dt(hours=1),
                "expires_at": datetime.utcnow() + timedelta(minutes=20),
                "revoked": False,
                "reason": "Temporary report review for legal handoff",
            },
            {"expires_at": datetime.utcnow() + timedelta(minutes=20), "revoked": False},
        )

        for user, score in [(inv1, 34.5), (inv2, 61.0), (auditor, 18.0), (compliance, 27.0)]:
            _ensure_row(
                db,
                RiskScore,
                {"user_id": user.id},
                {
                    "score": score,
                    "last_updated": _dt(hours=1),
                    "evidence_views_24h": 6,
                    "evidence_verifications_24h": 3,
                    "case_accesses_24h": 4,
                    "failed_auths_24h": 0,
                    "off_hours_actions_7d": 1,
                    "high_volume_access": score >= 50,
                    "unusual_hours": False,
                    "frequent_failures": False,
                },
                {
                    "score": score,
                    "last_updated": datetime.utcnow(),
                    "high_volume_access": score >= 50,
                },
            )

        # Compliance controls and mappings
        controls_before = db.query(ComplianceControl).count()
        seed_default_controls(db)
        controls_after = db.query(ComplianceControl).count()
        created_counts["controls"] += max(controls_after - controls_before, 0)

        controls = db.query(ComplianceControl).all()
        control_lookup = {c.control_id: c for c in controls}

        mapping_rows = [
            (
                "ISO27001-A.12.4",
                evidence_by_name["firewall_alert_bundle.csv"].id,
                case_alpha.id,
                "INTEGRITY_CERTIFICATE",
                "RPT-IC-ALPHA-001",
                "VERIFIED",
            ),
            (
                "NIST-AU-3",
                evidence_by_name["mailbox_export_case_alpha.txt"].id,
                case_alpha.id,
                "CHAIN_OF_CUSTODY",
                "RPT-COC-ALPHA-002",
                "LINKED",
            ),
            (
                "GDPR-ART17",
                deletion_candidate.id,
                case_beta.id,
                "DELETION_CERTIFICATE",
                "RPT-DEL-BETA-003",
                "VERIFIED",
            ),
        ]
        for control_id, evidence_id, case_id, report_type, report_ref, status in mapping_rows:
            control = control_lookup.get(control_id)
            if not control:
                continue
            _ensure_row(
                db,
                ComplianceControlMapping,
                {"control_uuid": control.id, "report_reference": report_ref},
                {
                    "evidence_id": evidence_id,
                    "case_id": case_id,
                    "report_type": report_type,
                    "mapping_status": status,
                    "mapped_by": compliance.id,
                    "notes": f"Demo mapping for {report_ref}",
                    "created_at": _dt(days=1),
                },
                {
                    "mapping_status": status,
                    "notes": f"Demo mapping for {report_ref}",
                },
            )

        # Policy governance
        req_payload = json.dumps({
            "brute_force_threshold": 4,
            "brute_force_window_minutes": 10,
            "mass_access_threshold": 8,
            "mass_access_window_minutes": 4,
        }, sort_keys=True)
        request_row, _ = _ensure_row(
            db,
            SecurityPolicyChangeRequest,
            {"policy_name": "ALERTING_POLICY", "reason": "Tighten thresholds for red-team week"},
            {
                "proposed_payload": req_payload,
                "status": "APPROVED",
                "requested_by": compliance.id,
                "requested_at": _dt(days=3),
                "reviewed_by": admin.id,
                "reviewed_at": _dt(days=2),
                "review_note": "Approved for demo drill",
            },
            {
                "status": "APPROVED",
                "reviewed_by": admin.id,
                "reviewed_at": _dt(days=2),
                "review_note": "Approved for demo drill",
            },
        )

        _ensure_row(
            db,
            SecurityPolicyVersion,
            {"policy_name": "ALERTING_POLICY", "version_number": 1},
            {
                "policy_payload": req_payload,
                "change_request_id": request_row.id,
                "approved_by": admin.id,
                "approved_at": _dt(days=2),
                "approval_note": "Initial approved demo policy",
            },
            {
                "policy_payload": req_payload,
                "approved_by": admin.id,
                "approved_at": _dt(days=2),
            },
        )

        # Audit trail markers
        audit_marker = db.query(AuditLog).filter(AuditLog.action == "DEMO_DATA_SEEDED").first()
        if not audit_marker:
            log_audit_event(
                db=db,
                action="DEMO_DATA_SEEDED",
                user_id=admin.id,
                resource_type="SYSTEM",
                resource_id="demo-seed-v1",
                details="Comprehensive demo dataset loaded",
                ip_address="127.0.0.1",
                user_agent="seed_demo_data.py",
            )

        db.commit()

        print("Demo seed completed successfully.")
        print("Created records summary:")
        for key, value in created_counts.items():
            print(f"  {key}: {value}")

        print("\nDemo login credentials:")
        print(f"  Password for all demo users: {DEMO_PASSWORD}")
        print("  admin_demo / admin.demo@evidex.local")
        print("  investigator_anna / anna.investigator@evidex.local")
        print("  investigator_rahul / rahul.investigator@evidex.local")
        print("  auditor_demo / auditor.demo@evidex.local")
        print("  compliance_demo / compliance.demo@evidex.local")

    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


if __name__ == "__main__":
    seed_demo_data()
