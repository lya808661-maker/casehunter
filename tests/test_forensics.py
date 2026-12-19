import hashlib
from pathlib import Path
from fastapi.testclient import TestClient
from app.core.config import settings
from app.main import app

client = TestClient(app)


def get_admin_token() -> str:
    res = client.post(
        "/api/v1/auth/login",
        data={"username": "admin", "password": "Admin@123"},
    )
    assert res.status_code == 200
    return res.json()["access_token"]


def test_full_forensic_flow_and_tamper_detection():
    token = get_admin_token()
    headers = {"Authorization": f"Bearer {token}"}

    # 1. إنشاء قضية
    case_res = client.post(
        "/api/v1/forensics/cases",
        headers=headers,
        json={
            "case_number": "CASE-TEST-2026",
            "title": "اختبار سلامة الأدلة الرقمية",
            "description": "اختبار آلي لدورة حياة الدليل وسلسلة العهدة",
        },
    )
    assert case_res.status_code in (200, 201)
    case_id = case_res.json()["id"]

    # 2. رفع دليل وحساب بصمته
    sample_content = b"Sample forensic log entry 2026-12-18\n"
    expected_sha256 = hashlib.sha256(sample_content).hexdigest()

    ev_res = client.post(
        f"/api/v1/forensics/cases/{case_id}/evidence",
        headers=headers,
        files={"file": ("sample_evidence.log", sample_content, "text/plain")},
    )
    assert ev_res.status_code in (200, 201)
    ev_data = ev_res.json()
    ev_id = ev_data["id"]
    assert ev_data["sha256_hash"] == expected_sha256
    assert ev_data["integrity_status"] == "verified"

    # 3. التحقق قبل التلاعب
    ver_ok = client.post(f"/api/v1/forensics/evidence/{ev_id}/verify", headers=headers)
    assert ver_ok.status_code == 200

    # 4. محاكاة التلاعب داخل مخزن الأدلة
    vault_files = list(Path(settings.VAULT_DIR).rglob("*"))
    target_files = [p for p in vault_files if p.is_file()]
    assert len(target_files) > 0
    vault_file = max(target_files, key=lambda p: p.stat().st_mtime)
    vault_file.chmod(0o644)
    vault_file.write_bytes(sample_content + b"TAMPERED_BYTE")

    # 5. التحقق بعد التلاعب يجب أن يكتشف التغيير
    ver_tampered = client.post(f"/api/v1/forensics/evidence/{ev_id}/verify", headers=headers)
    assert ver_tampered.status_code == 200
    assert ver_tampered.json().get("integrity_status") == "tampered" or "tampered" in str(ver_tampered.json()).lower()

    # 6. تصدير تقرير JSON
    rep_res = client.get(f"/api/v1/forensics/cases/{case_id}/report?format=json", headers=headers)
    assert rep_res.status_code == 200
    assert "report_sha256" in rep_res.json()