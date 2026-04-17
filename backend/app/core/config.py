"""Configuration settings for Evidex"""
import os
import hashlib
from pathlib import Path

# Evidence storage settings
MAX_FILE_SIZE = 100 * 1024 * 1024  # 100 MB
ALLOWED_FILE_TYPES = {
    # Documents
    "application/pdf",
    "application/msword",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    # Images
    "image/jpeg",
    "image/png",
    "image/gif",
    "image/bmp",
    # Video
    "video/mp4",
    "video/mpeg",
    "video/quicktime",
    # Archives
    "application/zip",
    "application/x-rar-compressed",
    # Text
    "text/plain",
    "text/csv",
    # Other
    "application/octet-stream"
}

# Storage paths
BASE_DIR = Path(__file__).resolve().parent.parent.parent
STORAGE_DIR = BASE_DIR / "storage" / "evidence"
QUARANTINE_STORAGE_DIR = BASE_DIR / "storage" / "quarantine"

# Ensure storage directory exists
STORAGE_DIR.mkdir(parents=True, exist_ok=True)
QUARANTINE_STORAGE_DIR.mkdir(parents=True, exist_ok=True)

# Encryption configuration
# WARNING: In production, use a proper KMS (Key Management Service)
# This master key should be:
# 1. Generated securely (e.g., os.urandom(32))
# 2. Stored in environment variable or secrets manager
# 3. Never committed to version control
# 4. Rotated periodically with key versioning
MASTER_ENCRYPTION_KEY = os.getenv(
    "EVIDEX_MASTER_KEY",
    # Default key for DEVELOPMENT ONLY - CHANGE IN PRODUCTION!
    "dev_key_DO_NOT_USE_IN_PROD_12345678901234567890123456789012"  # 64 hex chars = 32 bytes
)

# Convert hex string to bytes if needed
if isinstance(MASTER_ENCRYPTION_KEY, str):
    if len(MASTER_ENCRYPTION_KEY) == 64:  # Hex string (32 bytes = 64 hex chars)
        MASTER_ENCRYPTION_KEY = bytes.fromhex(MASTER_ENCRYPTION_KEY)
    else:
        # Pad or hash to 32 bytes
        MASTER_ENCRYPTION_KEY = hashlib.sha256(MASTER_ENCRYPTION_KEY.encode()).digest()

ENCRYPTION_KEY_ID = "evidex-master-key-v1"  # Key version for rotation

# KMS integration settings (Module 3 hardening)
# Supported providers:
# - local: uses in-process wrapping key for development/testing
# - aws-kms: uses AWS KMS Encrypt/Decrypt APIs (requires boto3 + AWS creds)
KMS_PROVIDER = os.getenv("EVIDEX_KMS_PROVIDER", "local").strip().lower()
KMS_KEY_ID = os.getenv("EVIDEX_KMS_KEY_ID", ENCRYPTION_KEY_ID)
KMS_AWS_REGION = os.getenv("EVIDEX_KMS_AWS_REGION", "")

# Continuous integrity monitoring toggles
ENABLE_INTEGRITY_MONITOR = os.getenv("EVIDEX_ENABLE_INTEGRITY_MONITOR", "true").strip().lower() == "true"

# Custody event digital signature configuration (Ed25519)
CUSTODY_SIGNING_KEY_ID = os.getenv("EVIDEX_CUSTODY_SIGNING_KEY_ID", "evidex-custody-signing-v1")
_custody_signing_private_key_hex = os.getenv("EVIDEX_CUSTODY_SIGNING_PRIVATE_KEY", "").strip()
if _custody_signing_private_key_hex:
    if len(_custody_signing_private_key_hex) != 64:
        raise RuntimeError("EVIDEX_CUSTODY_SIGNING_PRIVATE_KEY must be exactly 64 hex characters")
    CUSTODY_SIGNING_PRIVATE_KEY = bytes.fromhex(_custody_signing_private_key_hex)
else:
    # Deterministic development fallback derived from master key. Override in production.
    CUSTODY_SIGNING_PRIVATE_KEY = hashlib.sha256(MASTER_ENCRYPTION_KEY + b":custody-signing").digest()

# RFC3161 trusted timestamp authority integration (Module 8)
RFC3161_TSA_URL = os.getenv("EVIDEX_RFC3161_TSA_URL", "").strip()
RFC3161_TSA_TIMEOUT_SECONDS = int(os.getenv("EVIDEX_RFC3161_TSA_TIMEOUT_SECONDS", "10"))
RFC3161_TSA_VERIFY_TLS = os.getenv("EVIDEX_RFC3161_TSA_VERIFY_TLS", "true").strip().lower() == "true"
ALLOW_LOCAL_TSA_FALLBACK = os.getenv("EVIDEX_ALLOW_LOCAL_TSA_FALLBACK", "true").strip().lower() == "true"

# ============================================================================
# PHASE 10: ZERO TRUST SECURITY CONFIGURATION
# ============================================================================

class SecurityConfigRegistry:
    """
    Centralized security configuration management
    
    Zero Trust Principle: Configurable security controls with audit trail.
    All configuration changes must be logged and approved by admins.
    
    This class provides a single source of truth for:
    - Cryptographic algorithms and parameters
    - Retention policies
    - Access control thresholds
    - Risk scoring parameters
    - Session management
    """
    
    # Cryptographic Agility - Support for multiple hash algorithms
    SUPPORTED_HASH_ALGORITHMS = {
        "sha256_v1": {
            "name": "SHA-256",
            "algorithm": "sha256",
            "version": 1,
            "key_size": 256,
            "active": True,
            "description": "Current algorithm - SHA-256 (FIPS 140-2 approved)"
        },
        "sha512_v2": {
            "name": "SHA-512",
            "algorithm": "sha512",
            "version": 2,
            "key_size": 512,
            "active": False,  # Future migration
            "description": "Future algorithm - SHA-512 (enhanced security)"
        },
        "sha3_256_v3": {
            "name": "SHA3-256",
            "algorithm": "sha3_256",
            "version": 3,
            "key_size": 256,
            "active": False,  # Future migration
            "description": "Future algorithm - SHA3-256 (post-quantum ready)"
        }
    }
    
    # Current active hash algorithm
    CURRENT_HASH_ALGORITHM = "sha256_v1"
    
    # Dual-hash verification during migration
    ENABLE_DUAL_HASH = False  # Set True during algorithm migration
    MIGRATION_HASH_ALGORITHM = "sha512_v2"  # Secondary hash during migration
    
    # Evidence Retention Policies (in days)
    RETENTION_POLICY_DEFAULT = 2555  # 7 years (legal standard)
    RETENTION_POLICY_MIN = 365  # 1 year minimum
    RETENTION_POLICY_MAX = 3650  # 10 years maximum
    RETENTION_ARCHIVE_GRACE_DAYS = 0  # Archive immediately when retention_until has passed
    RETENTION_ENFORCEMENT_BATCH_SIZE = 500

    # Lifecycle deletion controls
    EVIDENCE_DELETION_MIN_APPROVALS = 2
    
    # Zero Trust Re-authentication
    SENSITIVE_OPERATION_MAX_AUTH_AGE_MINUTES = 5  # Re-auth required within 5 min
    STANDARD_SESSION_MAX_AGE_HOURS = 8  # Standard session lifetime
    REFRESH_TOKEN_MAX_AGE_DAYS = 30  # Refresh token lifetime
    
    # Just-In-Time Privilege Elevation
    DEFAULT_PRIVILEGE_DURATION_MINUTES = 15  # Default elevation duration
    MAX_PRIVILEGE_DURATION_MINUTES = 60  # Maximum elevation duration
    MIN_PRIVILEGE_DURATION_MINUTES = 5  # Minimum elevation duration
    
    # Context-Aware Access Control
    OFF_HOURS_START_UTC = 22  # 10 PM UTC
    OFF_HOURS_END_UTC = 6  # 6 AM UTC
    HIGH_FREQUENCY_THRESHOLD_PER_HOUR = 20  # Actions per hour
    
    # Insider Threat Risk Scoring
    RISK_SCORE_LOW_THRESHOLD = 20
    RISK_SCORE_MEDIUM_THRESHOLD = 50
    RISK_SCORE_HIGH_THRESHOLD = 75
    
    # Behavioral Thresholds (24-hour window)
    NORMAL_EVIDENCE_VIEWS_24H = 15
    NORMAL_VERIFICATIONS_24H = 5
    NORMAL_CASE_ACCESS_24H = 10
    NORMAL_FAILED_AUTHS_24H = 2
    NORMAL_OFF_HOURS_ACTIONS_7D = 3
    
    # Security Monitoring Thresholds (from Phase 7)
    BRUTE_FORCE_THRESHOLD = 5  # Failed login attempts
    BRUTE_FORCE_WINDOW_MINUTES = 15
    MASS_ACCESS_THRESHOLD = 10  # Evidence items accessed
    MASS_ACCESS_WINDOW_MINUTES = 5

    # Tamper-Resistant Audit Log Policies (Module 7)
    AUDIT_RETENTION_DAYS = 2555  # Align with 7-year legal retention baseline
    AUDIT_EXPORT_MAX_RECORDS = 5000
    AUDIT_WORM_APPEND_ONLY = True

    # Digital Signature and Sealing Policies (Module 8)
    EVIDENCE_SEAL_DEFAULT_MIN_SIGNATURES = 2
    EVIDENCE_SEAL_MAX_SIGNATURES = 5

    # Continuous Integrity Monitoring Policies (Module 6)
    INTEGRITY_MONITOR_POLICIES = {
        "STANDARD": {
            "interval_minutes": 30,
            "max_items": 500,
            "retry_attempts": 1,
            "escalation_threshold": 1,
            "description": "Default periodic verification for operational assurance",
        },
        "CASE_TRIAGE": {
            "interval_minutes": 15,
            "max_items": 100,
            "retry_attempts": 1,
            "escalation_threshold": 1,
            "description": "Higher-frequency checks for active triage cases",
        },
        "FORENSIC_STRICT": {
            "interval_minutes": 60,
            "max_items": 2000,
            "retry_attempts": 2,
            "escalation_threshold": 1,
            "description": "Strict deep verification for high-assurance/legal workflows",
        },
    }
    
    @classmethod
    def get_active_hash_algorithm(cls) -> dict:
        """Get current active hash algorithm configuration"""
        return cls.SUPPORTED_HASH_ALGORITHMS[cls.CURRENT_HASH_ALGORITHM]
    
    @classmethod
    def get_hash_algorithm_by_version(cls, version: int) -> dict:
        """Get hash algorithm by version number"""
        for algo_id, config in cls.SUPPORTED_HASH_ALGORITHMS.items():
            if config["version"] == version:
                return config
        return cls.SUPPORTED_HASH_ALGORITHMS[cls.CURRENT_HASH_ALGORITHM]
    
    @classmethod
    def validate_retention_period(cls, days: int) -> bool:
        """Validate retention period is within policy limits"""
        return cls.RETENTION_POLICY_MIN <= days <= cls.RETENTION_POLICY_MAX
    
    @classmethod
    def to_dict(cls) -> dict:
        """Export all configuration as dictionary (for admin UI)"""
        return {
            "hash_algorithms": cls.SUPPORTED_HASH_ALGORITHMS,
            "current_hash_algorithm": cls.CURRENT_HASH_ALGORITHM,
            "enable_dual_hash": cls.ENABLE_DUAL_HASH,
            "migration_hash_algorithm": cls.MIGRATION_HASH_ALGORITHM,
            "retention_policy": {
                "default_days": cls.RETENTION_POLICY_DEFAULT,
                "min_days": cls.RETENTION_POLICY_MIN,
                "max_days": cls.RETENTION_POLICY_MAX,
                "archive_grace_days": cls.RETENTION_ARCHIVE_GRACE_DAYS,
                "enforcement_batch_size": cls.RETENTION_ENFORCEMENT_BATCH_SIZE,
                "deletion_min_approvals": cls.EVIDENCE_DELETION_MIN_APPROVALS,
            },
            "zero_trust": {
                "sensitive_operation_max_auth_age_minutes": cls.SENSITIVE_OPERATION_MAX_AUTH_AGE_MINUTES,
                "standard_session_max_age_hours": cls.STANDARD_SESSION_MAX_AGE_HOURS
            },
            "privilege_elevation": {
                "default_duration_minutes": cls.DEFAULT_PRIVILEGE_DURATION_MINUTES,
                "max_duration_minutes": cls.MAX_PRIVILEGE_DURATION_MINUTES,
                "min_duration_minutes": cls.MIN_PRIVILEGE_DURATION_MINUTES
            },
            "risk_scoring": {
                "low_threshold": cls.RISK_SCORE_LOW_THRESHOLD,
                "medium_threshold": cls.RISK_SCORE_MEDIUM_THRESHOLD,
                "high_threshold": cls.RISK_SCORE_HIGH_THRESHOLD
            },
            "integrity_monitor": {
                "enabled": ENABLE_INTEGRITY_MONITOR,
                "policies": cls.INTEGRITY_MONITOR_POLICIES,
            },
            "audit_policy": {
                "retention_days": cls.AUDIT_RETENTION_DAYS,
                "export_max_records": cls.AUDIT_EXPORT_MAX_RECORDS,
                "worm_append_only": cls.AUDIT_WORM_APPEND_ONLY,
            },
            "evidence_sealing": {
                "default_min_signatures": cls.EVIDENCE_SEAL_DEFAULT_MIN_SIGNATURES,
                "max_signatures": cls.EVIDENCE_SEAL_MAX_SIGNATURES,
                "rfc3161_tsa_url": RFC3161_TSA_URL,
                "allow_local_tsa_fallback": ALLOW_LOCAL_TSA_FALLBACK,
            }
        }

# Create singleton instance
security_config = SecurityConfigRegistry()
