import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from sqlalchemy.orm import Session
from app.models.models import Case, CustodyLog, Evidence


def build_case_report_data(db: Session, case_id: int) -> dict:
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise ValueError("Case not found")

    evidences = (
        db.query(Evidence)
        .filter(Evidence.case_id == case.id)
        .order_by(Evidence.id.asc())
        .all()
    )

    evidence_blocks = []
    for ev in evidences:
        logs = (
            db.query(CustodyLog)
            .filter(CustodyLog.evidence_id == ev.id)
            .order_by(CustodyLog.id.asc())
            .all()
        )
        evidence_blocks.append(
            {
                "id": ev.id,
                "evidence_code": ev.evidence_code,
                "original_filename": ev.original_filename,
                "size_bytes": ev.size_bytes,
                "mime_detected": ev.mime_detected,
                "sha256_hash": ev.sha256_hash,
                "sha512_hash": ev.sha512_hash,
                "integrity_status": ev.integrity_status,
                "uploaded_by": ev.uploaded_by,
                "custody_chain": [
                    {
                        "id": lg.id,
                        "action": lg.action,
                        "actor": lg.actor,
                        "details": lg.details,
                        "timestamp_iso": lg.timestamp_iso,
                        "previous_hash": lg.previous_hash,
                        "entry_hash": lg.entry_hash,
                    }
                    for lg in logs
                ],
            }
        )

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "case": {
            "id": case.id,
            "case_number": case.case_number,
            "title": case.title,
            "description": case.description,
            "status": case.status,
        },
        "evidence_count": len(evidence_blocks),
        "evidences": evidence_blocks,
    }

    canonical = json.dumps(report, sort_keys=True, ensure_ascii=False).encode("utf-8")
    report["report_sha256"] = hashlib.sha256(canonical).hexdigest()
    return report


def export_case_pdf(report_data: dict, output_path: Path) -> Path:
    c = canvas.Canvas(str(output_path), pagesize=A4)
    width, height = A4
    y = height - 50

    def write_line(text: str, step: int = 16, bold: bool = False):
        nonlocal y
        if y < 60:
            c.showPage()
            y = height - 50
        c.setFont("Helvetica-Bold" if bold else "Helvetica", 10 if bold else 9)
        c.drawString(45, y, text[:115])
        y -= step

    case = report_data["case"]
    write_line("DIGITAL FORENSICS CASE REPORT", step=20, bold=True)
    write_line(f"Generated (UTC): {report_data['generated_at_utc']}")
    write_line(f"Report SHA-256: {report_data['report_sha256']}")
    write_line("-" * 95, step=18)

    write_line(f"Case Number: {case['case_number']} | Status: {case['status']}", bold=True)
    write_line(f"Title: {case['title']}")
    write_line(f"Description: {case['description'] or 'N/A'}", step=22)

    for ev in report_data["evidences"]:
        write_line(f"Evidence: {ev['evidence_code']} - {ev['original_filename']} ({ev['integrity_status']})", bold=True)
        write_line(f"Size: {ev['size_bytes']} bytes | MIME: {ev['mime_detected']}")
        write_line(f"SHA-256: {ev['sha256_hash']}")
        write_line(f"Custody Entries: {len(ev['custody_chain'])}", step=18)
        for lg in ev["custody_chain"]:
            write_line(f"   [{lg['timestamp_iso']}] {lg['action']} by {lg['actor']} | Hash: {lg['entry_hash'][:16]}...")
        y -= 10

    c.save()
    return output_path