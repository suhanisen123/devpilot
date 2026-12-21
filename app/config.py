"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
import secrets
from functools import lru_cache


class Settings:
    """Central runtime configuration with safe local defaults."""

    APP_NAME: str = "DevPilot"
    APP_VERSION: str = "1.0.0"
    API_PREFIX: str = "/api/v1"

    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./devpilot.db")
    JWT_SECRET_KEY: str = os.getenv("JWT_SECRET_KEY") or secrets.token_urlsafe(32)
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = int(os.getenv("JWT_EXPIRE_MINUTES", "60"))

    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
    AI_PROVIDER_TIMEOUT_SEC: float = float(os.getenv("AI_PROVIDER_TIMEOUT_SEC", "12.0"))

    MAX_CODE_BYTES: int = int(os.getenv("MAX_CODE_BYTES", "200000"))
    ANALYSIS_TIMEOUT_SEC: int = int(os.getenv("ANALYSIS_TIMEOUT_SEC", "20"))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
