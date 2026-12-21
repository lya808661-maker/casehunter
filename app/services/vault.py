import hashlib
import os
import stat
import uuid
from pathlib import Path
from typing import Optional, Tuple

FIVE_GB_BYTES: int = 5 * 1024 * 1024 * 1024  # 5 GB
DEFAULT_CHUNK_SIZE: int = 4 * 1024 * 1024  # 4 MB لكل جزء

ALLOWED_EXTENSIONS: set[str] = {
    ".dd",
    ".raw",
    ".e01",
    ".aff",
    ".img",
    ".iso",
    ".log",
    ".txt",
    ".csv",
    ".json",
    ".xml",
    ".pcap",
    ".pcapng",
    ".zip",
    ".7z",
    ".tar",
    ".gz",
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
}

BLOCKED_EXTENSIONS: set[str] = {
    ".exe",
    ".bat",
    ".cmd",
    ".com",
    ".msi",
    ".scr",
    ".pif",
    ".ps1",
    ".psm1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".wsh",
    ".sh",
    ".bash",
    ".zsh",
    ".apk",
    ".ipa",
    ".dll",
    ".so",
    ".dylib",
    ".jar",
}


class EvidenceSizeExceededError(ValueError):
    """يُرفع عند تجاوز حجم ملف الدليل الحد الأقصى المسموح (5 GB)."""


def validate_vault_extension(original_filename: str) -> str:
    """التحقق من امتداد الملف وحظر الملفات التنفيذية والخطيرة."""
    ext = Path(original_filename).suffix.lower()
    if not ext:
        raise ValueError("Evidence file must have a valid extension.")
    if ext in BLOCKED_EXTENSIONS:
        raise ValueError(f"Executable or high-risk file type '{ext}' is not allowed.")
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"File extension '{ext}' is not allowed for digital evidence.")
    return ext[:12]


def compute_file_hashes(
    file_path: Path, chunk_size: int = DEFAULT_CHUNK_SIZE
) -> Tuple[str, str, int]:
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    total_size = 0

    with file_path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            sha256.update(chunk)
            sha512.update(chunk)
            total_size += len(chunk)

    return sha256.hexdigest(), sha512.hexdigest(), total_size


def save_evidence_to_vault(
    file_obj,
    vault_dir: Path,
    original_filename: str,
    max_size_bytes: int = FIVE_GB_BYTES,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> dict:
    safe_ext = validate_vault_extension(original_filename)
    storage_name = f"{uuid.uuid4().hex}{safe_ext}"
    resolved_vault = vault_dir.resolve()
    resolved_vault.mkdir(parents=True, exist_ok=True)
    target_path = (resolved_vault / storage_name).resolve()

    if resolved_vault not in target_path.parents:
        raise ValueError("Invalid vault target path detected.")

    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    size_bytes = 0

    try:
        with target_path.open("wb") as out:
            while True:
                chunk = file_obj.read(chunk_size)
                if not chunk:
                    break
                size_bytes += len(chunk)
                if size_bytes > max_size_bytes:
                    raise EvidenceSizeExceededError(
                        "Evidence file exceeds maximum allowed size of 5 GB."
                    )
                out.write(chunk)
                sha256.update(chunk)
                sha512.update(chunk)
    except Exception:
        # إزالة الملف الجزئي إذا فشل الرفع أو تجاوز الحد الأقصى
        if target_path.exists():
            try:
                os.chmod(target_path, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
            target_path.unlink(missing_ok=True)
        raise

    # ضبط الملف كقراءة فقط قدر الإمكان
    try:
        os.chmod(target_path, stat.S_IREAD)
    except OSError:
        pass

    return {
        "storage_name": storage_name,
        "storage_path": str(target_path),
        "size_bytes": size_bytes,
        "sha256": sha256.hexdigest(),
        "sha512": sha512.hexdigest(),
    }


def check_evidence_integrity(storage_path_str: str, expected_sha256: str) -> dict:
    path = Path(storage_path_str)
    if not path.exists() or not path.is_file():
        return {
            "status": "missing",
            "is_intact": False,
            "actual_sha256": None,
            "expected_sha256": expected_sha256,
        }

    actual_sha256, actual_sha512, size_bytes = compute_file_hashes(path)
    is_intact = actual_sha256.lower() == expected_sha256.lower()

    return {
        "status": "verified" if is_intact else "tampered",
        "is_intact": is_intact,
        "actual_sha256": actual_sha256,
        "actual_sha512": actual_sha512,
        "expected_sha256": expected_sha256,
        "size_bytes": size_bytes,
    }