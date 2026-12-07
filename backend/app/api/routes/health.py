"""Health-check API routes for FastAPI and Express gateway verification."""

from datetime import datetime, timezone

from fastapi import APIRouter

from app.core.config import get_settings
from app.core.database import check_db_connection
from app.schemas.health import HealthCheckResponse

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthCheckResponse)
@router.get("/api/v1/health", response_model=HealthCheckResponse)
def health_check() -> HealthCheckResponse:
    """Verify service availability, database connectivity, and server configuration."""
    settings = get_settings()
    db_ok = check_db_connection()

    return HealthCheckResponse(
        status="ok" if db_ok else "degraded",
        service=settings.app_name,
        environment=settings.app_env,
        database_connected=db_ok,
        gemini_configured=settings.gemini_configured,
        gigw_manual_present=settings.manual_exists,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )
