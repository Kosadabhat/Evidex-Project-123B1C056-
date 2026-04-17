"""Storage service for encrypted evidence files"""
import os
from pathlib import Path
from uuid import UUID
from app.core.config import STORAGE_DIR, QUARANTINE_STORAGE_DIR

def save_encrypted_file(evidence_id: UUID, encrypted_data: bytes) -> str:
    """Save encrypted evidence file to storage
    
    Returns:
        storage_path: Relative path to the stored file
    """
    filename = f"{evidence_id}.enc"
    file_path = STORAGE_DIR / filename
    
    # Write encrypted data to file
    with open(file_path, "wb") as f:
        f.write(encrypted_data)
    
    # Return relative path for database storage
    return f"storage/evidence/{filename}"

def read_encrypted_file(storage_path: str) -> bytes:
    """Read encrypted evidence file from storage"""
    # Convert relative path to absolute
    file_path = Path(storage_path)
    if not file_path.is_absolute():
        file_path = STORAGE_DIR.parent.parent / file_path
    
    if not file_path.exists():
        raise FileNotFoundError(f"Evidence file not found: {storage_path}")
    
    with open(file_path, "rb") as f:
        return f.read()


def save_quarantined_file(quarantine_id: UUID, encrypted_data: bytes) -> str:
    """Save suspicious evidence file into encrypted quarantine storage."""
    filename = f"{quarantine_id}.qenc"
    file_path = QUARANTINE_STORAGE_DIR / filename

    with open(file_path, "wb") as f:
        f.write(encrypted_data)

    return f"storage/quarantine/{filename}"

def delete_file(storage_path: str) -> bool:
    """Delete file from storage (use with extreme caution)"""
    file_path = Path(storage_path)
    if not file_path.is_absolute():
        file_path = STORAGE_DIR.parent.parent / file_path
    
    if file_path.exists():
        os.remove(file_path)
        return True
    return False
