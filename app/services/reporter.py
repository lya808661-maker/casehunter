import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas
from sqlalchemy.orm import Session
from app.models.models import Case, CustodyLog, Evidence


def _format_human_size(size_bytes: int) -> str:
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.2f} KB"
    if size_bytes < 1024 * 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.2f} MB"
    return f"{size_bytes / (1024 * 1024 * 1024):.2f} GB"


def _read_text_preview(storage_path: Path, max_chars: int = 1200) -> str:
    if not storage_path.exists() or not storage_path.is_file():
        return ""
    if storage_path.suffix.lower() not in {".log", ".txt", ".csv", ".json", ".xml", ".md"}:
        return ""
    try:
        with storage_path.open("rb") as f:
            raw = f.read(16384)
        text = raw.decode("utf-8", errors="ignore").strip()
        return text[:max_chars]
    except OSError:
        return ""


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

        parsed_analysis = {}
        try:
            parsed_analysis = json.loads(ev.analysis_json or "{}")
        except json.JSONDecodeError:
            parsed_analysis = {}

        text_iocs = parsed_analysis.get("text_iocs") or {}
        text_preview = _read_text_preview(Path(ev.storage_path))

        evidence_blocks.append(
            {
                "id": ev.id,
                "evidence_code": ev.evidence_code,
                "original_filename": ev.original_filename,
                "storage_path": ev.storage_path,
                "size_bytes": ev.size_bytes,
                "size_human": _format_human_size(ev.size_bytes),
                "mime_detected": ev.mime_detected,
                "sha256_hash": ev.sha256_hash,
                "sha512_hash": ev.sha512_hash,
                "integrity_status": ev.integrity_status,
                "uploaded_by": ev.uploaded_by,
                "urls": text_iocs.get("urls", []),
                "ipv4": text_iocs.get("ipv4", []),
                "emails": text_iocs.get("emails", []),
                "text_preview": text_preview,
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
    margin_x = 45
    usable_width = width - (margin_x * 2)
    y = height - 50

    def ensure_space(needed_height: int = 24):
        nonlocal y
        if y - needed_height < 55:
            c.showPage()
            y = height - 50

    def write_line(text: str, step: int = 15, bold: bool = False):
        nonlocal y
        ensure_space(step + 6)
        c.setFont("Helvetica-Bold" if bold else "Helvetica", 10 if bold else 9)
        c.drawString(margin_x, y, str(text)[:115])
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
        write_line(
            f"Evidence: {ev['evidence_code']} - {ev['original_filename']} ({ev['integrity_status']})",
            bold=True,
        )
        write_line(
            f"Size: {ev['size_human']} ({ev['size_bytes']} bytes) | MIME: {ev['mime_detected']}"
        )
        write_line(f"SHA-256: {ev['sha256_hash']}")

        # 1) تضمين الصورة داخل الـ PDF إذا كان الدليل صورة
        storage_file = Path(ev.get("storage_path", ""))
        if str(ev.get("mime_detected", "")).startswith("image/") and storage_file.exists():
            try:
                img_reader = ImageReader(str(storage_file))
                iw, ih = img_reader.getSize()
                max_w = usable_width
                max_h = 200
                scale = min(max_w / float(iw), max_h / float(ih), 1.0)
                draw_w = iw * scale
                draw_h = ih * scale

                ensure_space(int(draw_h) + 25)
                write_line("Attached Image Evidence:", bold=True, step=16)
                c.drawImage(
                    img_reader,
                    margin_x,
                    y - draw_h,
                    width=draw_w,
                    height=draw_h,
                    preserveAspectRatio=True,
                    mask="auto",
                )
                y -= int(draw_h) + 16
            except Exception as exc:
                write_line(f"Image preview skipped: {exc}")

        # 2) طباعة الروابط والمؤشرات المستخرجة
        urls = ev.get("urls") or []
        if urls:
            write_line("Extracted URLs:", bold=True, step=15)
            for u in urls[:30]:
                write_line(f"  - {u}", step=14)

        ipv4_list = ev.get("ipv4") or []
        if ipv4_list:
            write_line(f"Extracted IPv4: {', '.join(ipv4_list[:20])}", step=15)

        # 3) طباعة مقتطف من الكلام / النص داخل الملف
        preview_text = (ev.get("text_preview") or "").strip()
        if preview_text:
            write_line("Extracted File Content Preview:", bold=True, step=15)
            for raw_line in preview_text.splitlines()[:35]:
                clean_line = raw_line.strip()
                if not clean_line:
                    continue
                for idx in range(0, len(clean_line), 105):
                    write_line(f"  {clean_line[idx:idx + 105]}", step=14)

        # 4) سلسلة العهدة
        write_line(f"Custody Entries: {len(ev['custody_chain'])}", bold=True, step=16)
        for lg in ev["custody_chain"]:
            write_line(
                f"   [{lg['timestamp_iso']}] {lg['action']} by {lg['actor']} | Hash: {lg['entry_hash'][:16]}...",
                step=14,
            )
        y -= 12

    c.save()
    return output_path