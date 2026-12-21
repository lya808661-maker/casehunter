from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import hashlib
import re
import secrets


MAX_EVIDENCE_SIZE_BYTES: int = 5 * 1024 * 1024 * 1024  # 5 GB
CHUNK_SIZE_BYTES: int = 4 * 1024 * 1024  # 4 MB لكل جزء

# عدّل هذه القائمة حسب نوع الأدلة المسموح في مشروعك
ALLOWED_EXTENSIONS: set[str] = {
    ".dd",
    ".raw",
    ".e01",
    ".img",
    ".iso",
    ".log",
    ".txt",
    ".csv",
    ".json",
    ".pcap",
    ".pcapng",
    ".zip",
    ".7z",
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
}

# امتدادات خطيرة أو غير مسموحة كأدلة مباشرة
BLOCKED_EXTENSIONS: set[str] = {
    ".exe",
    ".bat",
    ".cmd",
    ".com",
    ".msi",
    ".scr",
    ".pif",
    ".ps1",
    ".vbs",
    ".js",
    ".jse",
    ".wsf",
    ".sh",
    ".bash",
    ".apk",
    ".dll",
    ".so",
}


class EvidenceValidationError(Exception):
    """استثناء يُرفع عند فشل التحقق من بيانات القضية أو ملف الدليل."""


@dataclass
class CaseRecord:
    case_number: str
    title: str
    description: str
    created_at: str


@dataclass
class EvidenceResult:
    case_number: str
    filename: str
    file_size_bytes: int
    sha256_hash: str
    saved_path: str


def generate_case_number(sequence_number: int | None = None) -> str:
    """
    توليد رقم قضية تلقائي بعد إدخال الاسم والوصف.
    مثال: CASE-2026-0001 أو CASE-2026-A9F3K2
    """
    year = datetime.now().strftime("%Y")
    if sequence_number is not None and sequence_number > 0:
        return f"CASE-{year}-{sequence_number:04d}"
    suffix = secrets.token_hex(3).upper()
    return f"CASE-{year}-{suffix}"


def validate_case_inputs(title: str, description: str) -> tuple[str, str]:
    """التحقق من صحة اسم القضية والوصف قبل توليد رقم القضية."""
    clean_title = " ".join(title.strip().split())
    clean_description = description.strip()

    if len(clean_title) < 3:
        raise EvidenceValidationError("اسم القضية يجب أن يكون 3 أحرف على الأقل.")
    if len(clean_title) > 150:
        raise EvidenceValidationError("اسم القضية طويل جداً (الحد الأقصى 150 حرفاً).")
    if len(clean_description) < 10:
        raise EvidenceValidationError("وصف القضية يجب أن يكون واضحاً (10 أحرف على الأقل).")
    if len(clean_description) > 2000:
        raise EvidenceValidationError("وصف القضية تجاوز الحد المسموح (2000 حرف).")

    return clean_title, clean_description


def sanitize_filename(filename: str) -> str:
    """تنظيف اسم الملف لمنع هجمات Path Traversal أو الرموز الخطيرة."""
    base_name = Path(filename).name
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", base_name)
    if not safe_name or safe_name in {".", ".."}:
        raise EvidenceValidationError("اسم ملف الدليل غير صالح.")
    return safe_name


def validate_file_extension(safe_filename: str) -> str:
    """التحقق من امتداد الملف وحظر الملفات التنفيذية/الخطيرة."""
    ext = Path(safe_filename).suffix.lower()
    if not ext:
        raise EvidenceValidationError("يجب أن يحتوي ملف الدليل على امتداد معروف.")
    if ext in BLOCKED_EXTENSIONS:
        raise EvidenceValidationError(
            f"غير مسموح برفع ملفات من نوع ({ext}) كدليل رقمي مباشر."
        )
    if ext not in ALLOWED_EXTENSIONS:
        raise EvidenceValidationError(
            f"امتداد الملف ({ext}) غير مدعوم ضمن قائمة الأدلة المسموحة."
        )
    return ext


def process_evidence_stream(
    file_obj,
    original_filename: str,
    case_number: str,
    storage_dir: str = "evidence_storage",
    declared_size_bytes: int | None = None,
) -> EvidenceResult:
    """
    التحقق من حجم الملف (بحد أقصى 5 GB)، حفظه على القرص، وحساب SHA-256 بالأجزاء.
    file_obj: أي كائن يدعم قراءة الأجزاء عبر file_obj.read(size).
    """
    safe_name = sanitize_filename(original_filename)
    validate_file_extension(safe_name)

    if declared_size_bytes is not None and declared_size_bytes > MAX_EVIDENCE_SIZE_BYTES:
        raise EvidenceValidationError(
            "حجم الملف يتجاوز الحد الأقصى المسموح وهو 5 جيجابايت (5 GB)."
        )

    case_folder = Path(storage_dir) / case_number
    case_folder.mkdir(parents=True, exist_ok=True)
    final_path = case_folder / safe_name

    sha256_hasher = hashlib.sha256()
    total_bytes_written = 0

    try:
        with open(final_path, "wb") as out_file:
            while True:
                chunk = file_obj.read(CHUNK_SIZE_BYTES)
                if not chunk:
                    break

                total_bytes_written += len(chunk)
                if total_bytes_written > MAX_EVIDENCE_SIZE_BYTES:
                    raise EvidenceValidationError(
                        "تم إيقاف الرفع لأن حجم الملف تجاوز 5 جيجابايت (5 GB)."
                    )

                sha256_hasher.update(chunk)
                out_file.write(chunk)

        if total_bytes_written == 0:
            raise EvidenceValidationError("ملف الدليل فارغ ولا يحتوي على بيانات.")

    except Exception:
        # حذف الملف الجزئي إذا فشل التحقق أو تجاوز الحجم
        if final_path.exists():
            final_path.unlink(missing_ok=True)
        raise

    return EvidenceResult(
        case_number=case_number,
        filename=safe_name,
        file_size_bytes=total_bytes_written,
        sha256_hash=sha256_hasher.hexdigest(),
        saved_path=str(final_path),
    )