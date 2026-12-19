from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from app.api.v1 import auth, forensics
from app.core.config import settings
from app.db.session import Base, engine, SessionLocal
import app.models  # noqa: F401

Base.metadata.create_all(bind=engine)
db = SessionLocal()
try:
    auth.ensure_default_admin(db)
finally:
    db.close()    
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Enterprise Digital Forensics, Evidence Vault, Integrity Verification & Chain of Custody API",
)

templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent / "templates"))

app.include_router(auth.router, prefix="/api/v1")
app.include_router(forensics.router, prefix="/api/v1")

@app.get("/", response_class=HTMLResponse)
def dashboard_page(request: Request):
    return templates.TemplateResponse(request, "dashboard.html")

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(request, "login.html")

@app.get("/cases", response_class=HTMLResponse)
def cases_page(request: Request):
    return templates.TemplateResponse(request, "cases.html")

@app.get("/evidence", response_class=HTMLResponse)
def evidence_page(request: Request):
    return templates.TemplateResponse(request, "evidence.html")



@app.get("/health")
def health_check():
    return JSONResponse(
        {
            "status": "healthy",
            "app": settings.APP_NAME,
            "version": settings.APP_VERSION,
        }
    )