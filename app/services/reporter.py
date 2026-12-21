import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas
from sqlalchemy.orm import Session
from app.models.models import Case, CustodyLog, Evidence

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif"}
TEXT_EXTENSIONS = {".log", ".txt", ".csv", ".json", ".xml", ".md"}

_ARABIC_FONT_NAME = "Helvetica"
_ARABIC_BOLD_FONT_NAME = "Helvetica-Bold"
_FONT_REGISTERED = False


def _has_arabic(text: str) -> bool:
    return any("\u0600" <= ch <= "\u06FF" or "\u0750" <= ch <= "\u077F" for ch in (text or ""))


def _register_arabic_font() -> None:
    global _ARABIC_FONT_NAME, _ARABIC_BOLD_FONT_NAME, _FONT_REGISTERED
    if _FONT_REGISTERED:
        return

    candidates = [
        (r"C:\Windows\Fonts\arial.ttf", r"C:\Windows\Fonts\arialbd.ttf", "CaseHunterArial"),
        (r"C:\Windows\Fonts\tahoma.ttf", r"C:\Windows\Fonts\tahomabd.ttf", "CaseHunterTahoma"),
        (
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "CaseHunterDejaVu",
        ),
    ]

    for regular_path, bold_path, font_key in candidates:
        if os.path.exists(regular_path):
            try:
                pdfmetrics.registerFont(TTFont(font_key, regular_path))
                _ARABIC_FONT_NAME = font_key
                if os.path.exists(bold_path):
                    pdfmetrics.registerFont(TTFont(f"{font_key}-Bold", bold_path))
                    _ARABIC_BOLD_FONT_NAME = f"{font_key}-Bold"
                else:
                    _ARABIC_BOLD_FONT_NAME = font_key
                _FONT_REGISTERED = True
                return
            except Exception:
                continue

    _FONT_REGISTERED = True


def _shape_text(text: str) -> str:
    s = str(text or "")
    if not _has_arabic(s):
        return s
    try:
        import arabic_reshaper
        from bidi.algorithm import get_display

        reshaped = arabic_reshaper.reshape(s)
        return get_display(reshaped)
    except Exception:
        return s


def _format_human_size(size_bytes: int) -> str:
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.2f} KB"
    if size_bytes < 1024 * 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.2f} MB"
    return f"{size_bytes / (1024 * 1024 * 1024):.2f} GB"


def _read_text_content(storage_path: Path, max_chars: int = 15000) -> str:
    if not storage_path.exists() or not storage_path.is_file():
        return ""
    if storage_path.suffix.lower() not in TEXT_EXTENSIONS:
        return ""
    try:
        with storage_path.open("rb") as f:
            raw = f.read(262144)
        text = raw.decode("utf-8", errors="replace")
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
        ev_path = Path(ev.storage_path)
        text_content = _read_text_content(ev_path)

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
                "text_content": text_content,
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
    _register_arabic_font()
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

    def write_line(text: str, step: int = 16, bold: bool = False):
        nonlocal y
        ensure_space(step + 6)
        raw_str = str(text)
        is_ar = _has_arabic(raw_str)
        font_name = (
            (_ARABIC_BOLD_FONT_NAME if bold else _ARABIC_FONT_NAME)
            if is_ar
            else ("Helvetica-Bold" if bold else "Helvetica")
        )
        c.setFont(font_name, 10 if bold else 9)
        rendered = _shape_text(raw_str[:115])
        if is_ar:
            c.drawRightString(width - margin_x, y, rendered)
        else:
            c.drawString(margin_x, y, rendered)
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
        ext = storage_file.suffix.lower()
        is_image = str(ev.get("mime_detected", "")).startswith("image/") or ext in IMAGE_EXTENSIONS
        if is_image and storage_file.exists():
            try:
                img_reader = ImageReader(str(storage_file))
                iw, ih = img_reader.getSize()
                max_w = usable_width
                max_h = 220
                scale = min(max_w / float(iw), max_h / float(ih), 1.0)
                draw_w = max(iw * scale, 40.0)
                draw_h = max(ih * scale, 40.0)

                ensure_space(int(draw_h) + 28)
                write_line("Attached Image:", bold=True, step=16)
                c.drawImage(
                    img_reader,
                    margin_x,
                    y - draw_h,
                    width=draw_w,
                    height=draw_h,
                    preserveAspectRatio=True,
                    mask="auto",
                )
                y -= int(draw_h) + 18
            except Exception as exc:
                write_line(f"Image preview error: {exc}")

        # 2) طباعة أي كلام موجود داخل الملف النصي
        text_content = ev.get("text_content") or ""
        if text_content.strip():
            write_line("File Content:", bold=True, step=16)
            for raw_line in text_content.splitlines()[:150]:
                if raw_line == "":
                    y -= 8
                    continue
                for idx in range(0, len(raw_line), 90):
                    write_line(raw_line[idx : idx + 90], step=15)

        # 3) طباعة الروابط والمؤشرات المستخرجة
        urls = ev.get("urls") or []
        if urls:
            write_line("Extracted URLs:", bold=True, step=15)
            for u in urls[:30]:
                write_line(f"  - {u}", step=14)

        ipv4_list = ev.get("ipv4") or []
        if ipv4_list:
            write_line(f"Extracted IPv4: {', '.join(ipv4_list[:20])}", step=15)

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