import json
import uuid
from typing import List
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from fastapi.responses import FileResponse
from app.services.reporter import build_case_report_data, export_case_pdf
from sqlalchemy.orm import Session
from app.api.v1.auth import get_current_user
from app.core.config import settings
from app.db.session import get_db
from app.models.models import Case, CustodyLog, Evidence, User
from app.schemas.schemas import CaseCreate, CaseOut, CustodyLogOut, EvidenceOut
from app.services.analyzer import analyze_evidence_file
from app.services.custody_service import append_custody_log, verify_custody_chain
from app.services.vault import check_evidence_integrity, save_evidence_to_vault

router = APIRouter(prefix="/forensics", tags=["Forensics & Chain of Custody"])


@router.post("/cases", response_model=CaseOut, status_code=status.HTTP_201_CREATED)
def create_case(
    payload: CaseCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    existing = db.query(Case).filter(Case.case_number == payload.case_number).first()
    if existing:
        raise HTTPException(status_code=400, detail="Case number already exists")

    new_case = Case(
        case_number=payload.case_number,
        title=payload.title,
        description=payload.description,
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
    return db.query(Case).order_by(Case.id.desc()).all()


@router.post("/cases/{case_id}/evidence", response_model=EvidenceOut, status_code=status.HTTP_201_CREATED)
def intake_evidence(
    case_id: int,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    if not file.filename:
        raise HTTPException(status_code=400, detail="Filename is required")

    try:
        stored = save_evidence_to_vault(file.file, settings.VAULT_DIR, file.filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if stored["size_bytes"] == 0:
        raise HTTPException(status_code=400, detail="Uploaded evidence file is empty")

    if stored["size_bytes"] > settings.MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(status_code=413, detail="Evidence file exceeds maximum size limit")

    analysis = analyze_evidence_file(stored["storage_path"], file.filename)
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
    return db.query(Evidence).filter(Evidence.case_id == case_id).order_by(Evidence.id.desc()).all()


@router.post("/evidence/{evidence_id}/verify")
def verify_evidence(
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    evidence = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")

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