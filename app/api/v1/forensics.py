import json
import secrets
import uuid
from pathlib import Path
from typing import List, Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.api.v1.auth import get_current_user, require_admin
from app.core.config import settings
from app.db.session import get_db
from app.models.models import Case, CustodyLog, Evidence, User
from app.schemas.schemas import CaseOut, CustodyLogOut, EvidenceOut
from app.services.analyzer import analyze_evidence_file
from app.services.custody_service import append_custody_log, verify_custody_chain
from app.services.reporter import build_case_report_data, export_case_pdf
from app.services.vault import check_evidence_integrity, save_evidence_to_vault

router = APIRouter(prefix="/forensics", tags=["Forensics & Chain of Custody"])

FIVE_MB_BYTES = 5 * 1024 * 1024
MAX_EVIDENCE_BYTES = min(
    FIVE_MB_BYTES,
    int(getattr(settings, "MAX_UPLOAD_SIZE_BYTES", FIVE_MB_BYTES)),
)

ALLOWED_EVIDENCE_EXTENSIONS: set[str] = {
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

BLOCKED_EVIDENCE_EXTENSIONS: set[str] = {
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


def _generate_unique_case_number(db: Session) -> str:
  for _ in range(10):
    candidate = f"CASE-{secrets.token_hex(3).upper()}"
    exists = db.query(Case.id).filter(Case.case_number == candidate).first()
    if not exists:
      return candidate
  return f"CASE-{uuid.uuid4().hex[:8].upper()}"


def _validate_evidence_file_metadata(
    filename: str, content_type: Optional[str]
) -> str:
  clean_name = Path(filename).name
  if not clean_name or clean_name in {".", ".."}:
    raise HTTPException(status_code=400, detail="Invalid evidence filename")

  ext = Path(clean_name).suffix.lower()
  if not ext:
    raise HTTPException(
        status_code=400,
        detail="Evidence file must have a valid extension",
    )

  if ext in BLOCKED_EVIDENCE_EXTENSIONS:
    raise HTTPException(
        status_code=400,
        detail=f"Executable or high-risk file type '{ext}' is not allowed as direct evidence",
    )

  if ext not in ALLOWED_EVIDENCE_EXTENSIONS:
    raise HTTPException(
        status_code=400,
        detail=f"File extension '{ext}' is not in the allowed evidence types",
    )

  if content_type and any(
      dangerous in content_type.lower()
      for dangerous in ("x-msdownload", "x-msdos-program", "x-sh", "x-bat")
  ):
    raise HTTPException(
        status_code=400,
        detail="Executable content type is not allowed",
    )

  return ext


def _get_authorized_case(db: Session, case_id: int, user: User) -> Case:
  case = db.query(Case).filter(Case.id == case_id).first()
  if not case:
    raise HTTPException(status_code=404, detail="Case not found")
  if user.role != "admin" and case.lead_investigator_id != user.id:
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Investigators can only access their assigned cases",
    )
  return case


@router.post(
    "/cases", response_model=CaseOut, status_code=status.HTTP_201_CREATED
)
def create_case(
    title: str = Form(...),
    description: str = Form(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
  clean_title = " ".join(title.strip().split())
  clean_description = description.strip()

  if len(clean_title) < 3:
    raise HTTPException(
        status_code=400, detail="Case title must be at least 3 characters"
    )
  if len(clean_description) < 5:
    raise HTTPException(status_code=400, detail="Case description is required")

  generated_case_number = _generate_unique_case_number(db)

  new_case = Case(
      case_number=generated_case_number,
      title=clean_title,
      description=clean_description,
      status="open",
      lead_investigator_id=current_user.id,
  )
  db.add(new_case)
  db.commit()
  db.refresh(new_case)
  return new_case


@router.get("/cases", response_model=List[CaseOut])
def list_cases(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
  if current_user.role == "admin":
    return db.query(Case).order_by(Case.id.desc()).all()
  return (
      db.query(Case)
      .filter(Case.lead_investigator_id == current_user.id)
      .order_by(Case.id.desc())
      .all()
  )


@router.post(
    "/cases/{case_id}/evidence",
    response_model=EvidenceOut,
    status_code=status.HTTP_201_CREATED,
)
def intake_evidence(
    case_id: int,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
  case = _get_authorized_case(db, case_id, current_user)

  if not file.filename:
    raise HTTPException(status_code=400, detail="Filename is required")

  _validate_evidence_file_metadata(file.filename, file.content_type)

  try:
    stored = save_evidence_to_vault(
        file.file,
        settings.VAULT_DIR,
        file.filename,
        max_size_bytes=MAX_EVIDENCE_BYTES,
    )
  except ValueError as exc:
    raise HTTPException(status_code=400, detail=str(exc))

  storage_path = Path(stored["storage_path"])

  if stored["size_bytes"] == 0:
    storage_path.unlink(missing_ok=True)
    raise HTTPException(status_code=400, detail="Uploaded evidence file is empty")

  if stored["size_bytes"] > MAX_EVIDENCE_BYTES:
    storage_path.unlink(missing_ok=True)
    raise HTTPException(
        status_code=413,
        detail="Evidence file exceeds maximum allowed size of 5 MB",
    )

  analysis = analyze_evidence_file(stored["storage_path"], file.filename)

  if analysis.get("is_executable_signature"):
    storage_path.unlink(missing_ok=True)
    raise HTTPException(
        status_code=400,
        detail="Detected executable binary signature inside uploaded file",
    )

  evidence_code = f"EVD-{uuid.uuid4().hex[:8].upper()}"

  evidence = Evidence(
      case_id=case.id,
      evidence_code=evidence_code,
      original_filename=file.filename,
      storage_name=stored["storage_name"],
      storage_path=stored["storage_path"],
      size_bytes=stored["size_bytes"],
      mime_detected=analysis["detected_mime"],
      sha256_hash=stored["sha256"],
      sha512_hash=stored["sha512"],
      integrity_status="verified",
      uploaded_by=current_user.username,
      analysis_json=json.dumps(analysis, ensure_ascii=False),
  )
  db.add(evidence)
  db.commit()
  db.refresh(evidence)

  append_custody_log(
      db=db,
      evidence_id=evidence.id,
      action="INTAKE",
      actor=current_user.username,
      details=f"Stored '{file.filename}' ({stored['size_bytes']} bytes) with SHA-256={stored['sha256']}",
  )

  return evidence


@router.get("/cases/{case_id}/evidence", response_model=List[EvidenceOut])
def list_case_evidence(
    case_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
  _get_authorized_case(db, case_id, current_user)
  return (
      db.query(Evidence)
      .filter(Evidence.case_id == case_id)
      .order_by(Evidence.id.desc())
      .all()
  )


@router.get("/evidence/{evidence_id}/file")
def open_evidence_file(
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
  evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
  if not evidence:
    raise HTTPException(status_code=404, detail="Evidence not found")

  _get_authorized_case(db, evidence.case_id, current_user)

  file_path = Path(evidence.storage_path)
  if not file_path.exists() or not file_path.is_file():
    raise HTTPException(
        status_code=404, detail="Stored evidence file is missing on disk"
    )

  append_custody_log(
      db=db,
      evidence_id=evidence.id,
      action="VIEW",
      actor=current_user.username,
      details=f"Opened evidence file '{evidence.original_filename}'",
  )

  media_type = evidence.mime_detected or "application/octet-stream"
  return FileResponse(
      path=str(file_path),
      media_type=media_type,
      filename=evidence.original_filename,
      content_disposition_type="inline",
  )


@router.post("/evidence/{evidence_id}/verify")
def verify_evidence(
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
  evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
  if not evidence:
    raise HTTPException(status_code=404, detail="Evidence not found")

  _get_authorized_case(db, evidence.case_id, current_user)

  result = check_evidence_integrity(evidence.storage_path, evidence.sha256_hash)
  evidence.integrity_status = result["status"]
  db.commit()

  action = "VERIFY" if result["is_intact"] else "TAMPER_ALERT"
  append_custody_log(
      db=db,
      evidence_id=evidence.id,
      action=action,
      actor=current_user.username,
      details=f"Integrity check status={result['status']}, actual_sha256={result['actual_sha256']}",
  )

  chain_status = verify_custody_chain(db, evidence.id)
  return {
      "evidence_id": evidence.id,
      "evidence_code": evidence.evidence_code,
      "integrity": result,
      "custody_chain": chain_status,
  }


@router.get("/evidence/{evidence_id}/custody", response_model=List[CustodyLogOut])
def get_custody_chain(
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
  evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
  if not evidence:
    raise HTTPException(status_code=404, detail="Evidence not found")

  _get_authorized_case(db, evidence.case_id, current_user)

  return (
      db.query(CustodyLog)
      .filter(CustodyLog.evidence_id == evidence_id)
      .order_by(CustodyLog.id.asc())
      .all()
  )


@router.get("/cases/{case_id}/report")
def export_case_report(
    case_id: int,
    format: str = "json",
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
  case = _get_authorized_case(db, case_id, current_user)
  if current_user.role != "admin" and case.lead_investigator_id != current_user.id:
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Only admin or lead investigator can export reports",
    )

  try:
    report_data = build_case_report_data(db, case_id)
  except ValueError as exc:
    raise HTTPException(status_code=404, detail=str(exc))

  if format.lower() == "pdf":
    pdf_path = settings.REPORTS_DIR / f"case_{case_id}_report.pdf"
    export_case_pdf(report_data, pdf_path)
    return FileResponse(
        path=str(pdf_path),
        media_type="application/pdf",
        filename=f"case_{case_id}_forensic_report.pdf",
    )

  return report_data


@router.delete("/cases/{case_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_case_admin_only(
    case_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
  case = db.query(Case).filter(Case.id == case_id).first()
  if not case:
    raise HTTPException(status_code=404, detail="Case not found")
  db.delete(case)
  db.commit()