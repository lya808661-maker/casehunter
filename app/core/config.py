from pathlib import Path
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    APP_NAME: str = "CaseHunter Enterprise Forensics"
    APP_VERSION: str = "2.0.0"
    SECRET_KEY: str = "CHANGE_THIS_TO_A_LONG_RANDOM_SECRET_KEY_2026"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 120
    DATABASE_URL: str = "sqlite:///./casehunter.db"

    BASE_DIR: Path = Path(__file__).resolve().parent.parent.parent
    VAULT_DIR: Path = BASE_DIR / "vault"
    REPORTS_DIR: Path = BASE_DIR / "reports"

    # الحد الأقصى المسموح لرفع ملف الدليل: 5 جيجابايت
    MAX_UPLOAD_SIZE_BYTES: int = 5 * 1024 * 1024 * 1024  # 5 GB
    UPLOAD_CHUNK_SIZE_BYTES: int = 4 * 1024 * 1024  # 4 MB لكل جزء

    class Config:
        env_file = ".env"


settings = Settings()
settings.VAULT_DIR.mkdir(parents=True, exist_ok=True)
settings.REPORTS_DIR.mkdir(parents=True, exist_ok=True)