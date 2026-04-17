"""Pydantic schemas for legal and compliance reports"""
from pydantic import BaseModel
from datetime import datetime
from uuid import UUID
from typing import List, Optional

class CustodyEventReport(BaseModel):
    """Single custody event in report"""
    action: str
    performed_by: UUID
    timestamp: datetime
    curr_hash: str
    signature: Optional[str] = None
    signature_key_id: Optional[str] = None
    
    class Config:
        from_attributes = True

class VerificationHistoryItem(BaseModel):
    """Single verification entry in report"""
    verification_timestamp: datetime
    integrity_status: str
    verified_by: UUID
    
class EvidenceMetadata(BaseModel):
    """Evidence metadata for reports"""
    evidence_id: UUID
    filename: str
    file_type: str
    file_size: int
    sha256_hash: str
    uploaded_by: UUID
    created_at: datetime
    
class ChainOfCustodyReport(BaseModel):
    """Complete chain of custody report for legal purposes"""
    report_generated_at: datetime
    compliance_standards: List[str]
    evidence: EvidenceMetadata
    custody_timeline: List[CustodyEventReport]
    custody_chain_valid: bool
    evidence_signature_valid: Optional[bool] = None
    evidence_sealed: Optional[bool] = None
    evidence_sealed_at: Optional[datetime] = None
    verification_history: List[VerificationHistoryItem]
    
class IntegrityCertificate(BaseModel):
    """Digital integrity certificate for evidence"""
    certificate_generated_at: datetime
    compliance_standards: List[str]
    evidence_id: UUID
    filename: str
    original_sha256_hash: str
    last_verification_timestamp: Optional[datetime]
    integrity_status: str
    verifier_id: Optional[UUID]
    verifier_role: Optional[str]
    statement: str
    
class ReportResponse(BaseModel):
    """Generic report response wrapper"""
    report_type: str
    generated_at: datetime
    generated_by: UUID
