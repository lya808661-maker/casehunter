import re
from pathlib import Path
from typing import Dict, List
from PIL import ExifTags, Image

MAGIC_SIGNATURES = [
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"%PDF-", "application/pdf"),
    (b"PK\x03\x04", "application/zip"),
    (b"MZ", "application/x-msdownload"),
    (b"\x7fELF", "application/x-elf"),
    (b"Rar!\x1a\x07", "application/x-rar-compressed"),
]

EXECUTABLE_MIMES = {"application/x-msdownload", "application/x-elf"}

IPV4_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
URL_PATTERN = re.compile(r"\bhttps?://[^\s<>\"']+\b", re.IGNORECASE)
EMAIL_PATTERN = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
SHA256_PATTERN = re.compile(r"\b[a-fA-F0-9]{64}\b")


def detect_magic_type(file_path: Path) -> str:
    with file_path.open("rb") as f:
        header = f.read(32)

    for magic, mime in MAGIC_SIGNATURES:
        if header.startswith(magic):
            return mime

    try:
        header.decode("utf-8")
        return "text/plain"
    except UnicodeDecodeError:
        return "application/octet-stream"


def extract_image_metadata(file_path: Path) -> Dict:
    info: Dict = {}
    try:
        with Image.open(file_path) as img:
            info["format"] = img.format
            info["mode"] = img.mode
            info["width"] = img.width
            info["height"] = img.height

            exif = img.getexif()
            exif_dict = {}
            if exif:
                for tag_id, val in exif.items():
                    tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    exif_dict[tag_name] = str(val)
            info["exif"] = exif_dict
    except Exception as exc:
        info["error"] = str(exc)
    return info


def extract_text_iocs(file_path: Path, max_bytes: int = 5 * 1024 * 1024) -> Dict[str, List[str]]:
    # قراءة أول max_bytes فقط مباشرة من الملف لتجنب تحميل ملفات ضخمة كاملة في الذاكرة
    with file_path.open("rb") as f:
        raw = f.read(max_bytes)

    text = raw.decode("utf-8", errors="ignore")

    return {
        "ipv4": sorted(set(IPV4_PATTERN.findall(text)))[:100],
        "urls": sorted(set(URL_PATTERN.findall(text)))[:100],
        "emails": sorted(set(EMAIL_PATTERN.findall(text)))[:100],
        "sha256_hashes": sorted(set(SHA256_PATTERN.findall(text)))[:100],
        "line_count": text.count("\n") + (1 if text else 0),
    }


def analyze_evidence_file(storage_path_str: str, original_filename: str) -> Dict:
    path = Path(storage_path_str)
    detected_mime = detect_magic_type(path)
    ext = Path(original_filename).suffix.lower()
    is_executable_signature = detected_mime in EXECUTABLE_MIMES

    result: Dict = {
        "original_filename": original_filename,
        "extension": ext,
        "detected_mime": detected_mime,
        "is_executable_signature": is_executable_signature,
        "extension_mismatch": is_executable_signature,
        "image_metadata": None,
        "text_iocs": None,
    }

    if ext in {".jpg", ".jpeg"} and detected_mime != "image/jpeg":
        result["extension_mismatch"] = True
    elif ext == ".png" and detected_mime != "image/png":
        result["extension_mismatch"] = True
    elif ext == ".pdf" and detected_mime != "application/pdf":
        result["extension_mismatch"] = True

    if is_executable_signature:
        return result

    if detected_mime.startswith("image/"):
        result["image_metadata"] = extract_image_metadata(path)
    elif detected_mime == "text/plain" or ext in {".log", ".txt", ".csv", ".json", ".xml", ".md"}:
        result["text_iocs"] = extract_text_iocs(path)

    return result