"""FastAPI application entry point for NEXAGOV Compliance Engine."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from sqlmodel import Session

from app.api.routes.ai_intelligence import router as ai_intelligence_router
from app.api.routes.assessments import router as assessments_router
from app.api.routes.autofix import router as autofix_router
from app.api.routes.health import router as health_router
from app.api.routes.rules import router as rules_router
from app.api.routes.verification import router as verification_router
from app.core.config import get_settings
from app.core.database import engine, init_db
from app.services.gigw_catalog import seed_catalog_sqlmodel


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    with Session(engine) as session:
        seed_catalog_sqlmodel(session)
    yield


def create_app() -> FastAPI:
    settings = get_settings()

    application = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        description=(
            "Backend API for NEXAGOV Digital Governance Intelligence: GIGW 3.0 compliance "
            "assessments, RAG citation retrieval, Gemini analysis, and verification reports."
        ),
        lifespan=lifespan,
    )

    origins = settings.cors_origin_list
    has_wildcard = "*" in origins
    application.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=not has_wildcard,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "Accept"],
    )

    application.include_router(health_router)
    application.include_router(rules_router)
    application.include_router(assessments_router)
    application.include_router(ai_intelligence_router)
    application.include_router(autofix_router)
    application.include_router(verification_router)
    return application


app = create_app()
