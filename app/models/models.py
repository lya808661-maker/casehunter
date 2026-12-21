from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, ForeignKey, DateTime, Boolean
from sqlalchemy.orm import relationship
from app.db.session import Base


def utcnow():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    full_name = Column(String(100), nullable=False)
    role = Column(String(20), nullable=False, default="investigator")  # admin | investigator | auditor
    hashed_password = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=utcnow)

    cases = relationship("Case", back_populates="lead_investigator")


class Case(Base):
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    case_number = Column(String(50), unique=True, index=True, nullable=False)
    title = Column(String(200), nullable=False)
    description = Column(Text, default="")
    status = Column(String(30), default="open")  # open | under_analysis | closed
    lead_investigator_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime, default=utcnow)

    lead_investigator = relationship("User", back_populates="cases")
    evidence_items = relationship("Evidence", back_populates="case", cascade="all, delete-orphan")


class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False)
    evidence_code = Column(String(60), unique=True, index=True, nullable=False)
    original_filename = Column(String(255), nullable=False)
    storage_name = Column(String(255), nullable=False)
    storage_path = Column(String(500), nullable=False)
    size_bytes = Column(Integer, nullable=False)
    mime_detected = Column(String(100), default="unknown")
    sha256_hash = Column(String(64), nullable=False, index=True)
    sha512_hash = Column(String(128), nullable=False)
    integrity_status = Column(String(20), default="verified")  # verified | tampered | missing
    uploaded_by = Column(String(50), nullable=False)
    uploaded_at = Column(DateTime, default=utcnow)
    analysis_json = Column(Text, default="{}")

    case = relationship("Case", back_populates="evidence_items")
    custody_logs = relationship("CustodyLog", back_populates="evidence", cascade="all, delete-orphan")
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False, index=True)

class CustodyLog(Base):
    __tablename__ = "custody_logs"

    id = Column(Integer, primary_key=True, index=True)
    evidence_id = Column(Integer, ForeignKey("evidence.id"), nullable=False)
    action = Column(String(50), nullable=False)  # INTAKE | VERIFY | ANALYZE | EXPORT | TAMPER_ALERT
    actor = Column(String(50), nullable=False)
    details = Column(Text, default="")
    timestamp_iso = Column(String(50), nullable=False)
    previous_hash = Column(String(64), nullable=False)
    entry_hash = Column(String(64), nullable=False)

    evidence = relationship("Evidence", back_populates="custody_logs")

    