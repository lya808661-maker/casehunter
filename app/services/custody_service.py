import hashlib
import json
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.models.models import CustodyLog

GENESIS_HASH = "0" * 64


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def compute_custody_hash(
    evidence_id: int,
    action: str,
    actor: str,
    details: str,
    timestamp_iso: str,
    previous_hash: str,
) -> str:
    payload = {
        "evidence_id": evidence_id,
        "action": action,
        "actor": actor,
        "details": details,
        "timestamp_iso": timestamp_iso,
        "previous_hash": previous_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def append_custody_log(
    db: Session,
    evidence_id: int,
    action: str,
    actor: str,
    details: str = "",
) -> CustodyLog:
    last_entry = (
        db.query(CustodyLog)
        .filter(CustodyLog.evidence_id == evidence_id)
        .order_by(CustodyLog.id.desc())
        .first()
    )
    previous_hash = last_entry.entry_hash if last_entry else GENESIS_HASH
    timestamp_iso = utc_now_iso()

    entry_hash = compute_custody_hash(
        evidence_id=evidence_id,
        action=action,
        actor=actor,
        details=details,
        timestamp_iso=timestamp_iso,
        previous_hash=previous_hash,
    )

    log = CustodyLog(
        evidence_id=evidence_id,
        action=action,
        actor=actor,
        details=details,
        timestamp_iso=timestamp_iso,
        previous_hash=previous_hash,
        entry_hash=entry_hash,
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return log


def verify_custody_chain(db: Session, evidence_id: int) -> dict:
    entries = (
        db.query(CustodyLog)
        .filter(CustodyLog.evidence_id == evidence_id)
        .order_by(CustodyLog.id.asc())
        .all()
    )

    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(entries):
        if entry.previous_hash != expected_prev:
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_at_index": idx,
                "broken_log_id": entry.id,
                "reason": "previous_hash mismatch: chain link broken or entry deleted/reordered",
            }

        recomputed = compute_custody_hash(
            evidence_id=entry.evidence_id,
            action=entry.action,
            actor=entry.actor,
            details=entry.details,
            timestamp_iso=entry.timestamp_iso,
            previous_hash=entry.previous_hash,
        )
        if recomputed != entry.entry_hash:
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_at_index": idx,
                "broken_log_id": entry.id,
                "reason": "entry_hash mismatch: custody log content was altered",
            }

        expected_prev = entry.entry_hash

    return {
        "valid": True,
        "total_entries": len(entries),
        "broken_at_index": None,
        "broken_log_id": None,
        "reason": "Custody hash chain verified with zero discrepancies",
    }