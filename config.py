import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "securecode-ai-dev-secret-change-me")
    DATABASE_PATH = BASE_DIR / "database" / "securecode.db"
    UPLOAD_FOLDER = BASE_DIR / "uploads"
    REPORT_FOLDER = BASE_DIR / "generated_reports"
    SAMPLE_FOLDER = BASE_DIR / "sample_files"
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024  # 1 MB
    # Python gets deep scan (Bandit + AST). Other languages get rule-based static checks.
    ALLOWED_EXTENSIONS = {".py", ".js", ".php", ".java"}
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    # SESSION_COOKIE_SECURE = True  # Enable when served over HTTPS
