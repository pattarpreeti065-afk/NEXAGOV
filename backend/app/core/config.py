"""Core configuration for the NEXAGOV FastAPI backend."""

from functools import lru_cache
import os
from pathlib import Path
from typing import List

try:
    from pydantic_settings import BaseSettings, SettingsConfigDict
    HAS_PYDANTIC_SETTINGS = True
except ImportError:  # pragma: no cover - stdlib fallback
    HAS_PYDANTIC_SETTINGS = False

    class BaseSettings:  # type: ignore[no-redef]
        def __init__(self) -> None:
            self.app_name = os.getenv("APP_NAME", "NEXAGOV Compliance Engine")
            self.app_env = os.getenv("APP_ENV", "development")
            self.host = os.getenv("HOST", "0.0.0.0")
            self.port = int(os.getenv("PORT", "8000"))
            self.database_url = os.getenv("DATABASE_URL", "sqlite:///./data/nexagov.db")
            self.gemini_api_key = os.getenv("GEMINI_API_KEY", "")
            self.gemini_model = os.getenv("GEMINI_MODEL", "gemini-4-hydrogen")
            self.gemini_embedding_model = os.getenv("GEMINI_EMBEDDING_MODEL", "gemini-embedding-2")
            self.gigw_manual_path = os.getenv(
                "GIGW_MANUAL_PATH", "../public/assets/aistudio/gigw_rule_8e3dc8c9.pdf"
            )
            self.gigw_rules_json_path = os.getenv(
                "GIGW_RULES_JSON_PATH", "./knowledge/gigw_3_0_rules.json"
            )
            self.cors_origins = os.getenv(
                "CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000"
            )

    def SettingsConfigDict(**_kwargs):  # type: ignore[misc]
        return {}


class Settings(BaseSettings):
    """Application settings loaded from environment variables or backend/.env."""

    app_name: str = "NEXAGOV Compliance Engine"
    app_env: str = "development"
    host: str = "0.0.0.0"
    port: int = 8000

    database_url: str = "sqlite:///./data/nexagov.db"

    gemini_api_key: str = ""
    gemini_model: str = "gemini-4-hydrogen"
    gemini_embedding_model: str = "gemini-embedding-2"

    gigw_manual_path: str = "../public/assets/aistudio/gigw_rule_8e3dc8c9.pdf"
    gigw_rules_json_path: str = "./knowledge/gigw_3_0_rules.json"
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origin_list(self) -> List[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def backend_dir(self) -> Path:
        return Path(__file__).resolve().parents[2]

    @property
    def resolved_manual_path(self) -> Path:
        candidate = Path(self.gigw_manual_path)
        if candidate.is_file():
            return candidate
        rel_backend = (self.backend_dir / self.gigw_manual_path).resolve()
        if rel_backend.is_file():
            return rel_backend
        workspace_asset = (
            self.backend_dir.parent / "public" / "assets" / "aistudio" / "gigw_rule_8e3dc8c9.pdf"
        ).resolve()
        if workspace_asset.is_file():
            return workspace_asset
        return rel_backend

    @property
    def resolved_rules_json_path(self) -> Path:
        candidate = Path(self.gigw_rules_json_path)
        if candidate.is_file():
            return candidate
        return (self.backend_dir / self.gigw_rules_json_path).resolve()

    @property
    def manual_exists(self) -> bool:
        return self.resolved_manual_path.is_file()

    @property
    def gemini_configured(self) -> bool:
        return bool(self.gemini_api_key.strip())


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
