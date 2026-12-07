"""Pydantic response schemas for health-check endpoints."""

from pydantic import BaseModel


class HealthCheckResponse(BaseModel):
    status: str
    service: str
    environment: str
    database_connected: bool
    gemini_configured: bool
    gigw_manual_present: bool
    timestamp: str
