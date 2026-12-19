from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    username: str


class CaseCreate(BaseModel):
    case_number: str = Field(..., min_length=3, max_length=50)
    title: str = Field(..., min_length=3, max_length=200)
    description: str = ""


class CaseOut(BaseModel):
    id: int
    case_number: str
    title: str
    description: str
    status: str
    created_at: datetime

    class Config:
        from_attributes = True


class EvidenceOut(BaseModel):
    id: int
    case_id: int
    evidence_code: str
    original_filename: str
    size_bytes: int
    mime_detected: str
    sha256_hash: str
    sha512_hash: str
    integrity_status: str
    uploaded_by: str
    uploaded_at: datetime
    analysis_json: str

    class Config:
        from_attributes = True


class CustodyLogOut(BaseModel):
    id: int
    evidence_id: int
    action: str
    actor: str
    details: str
    timestamp_iso: str
    previous_hash: str
    entry_hash: str

    class Config:
        from_attributes = True