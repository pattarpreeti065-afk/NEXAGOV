"""Database engine, session dependency, and schema initialization."""

from collections.abc import Generator
from pathlib import Path

from sqlalchemy import text
from sqlmodel import Session, SQLModel, create_engine

from app.core.config import get_settings


def _resolve_database_url(database_url: str, backend_dir: Path) -> str:
    if database_url.startswith("sqlite:///./"):
        rel_path = database_url.removeprefix("sqlite:///./")
        abs_path = (backend_dir / rel_path).resolve()
        abs_path.parent.mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{abs_path}"
    if database_url.startswith("sqlite:///"):
        raw_path = database_url.removeprefix("sqlite:///")
        if raw_path and raw_path != ":memory:":
            Path(raw_path).parent.mkdir(parents=True, exist_ok=True)
    return database_url


settings = get_settings()
resolved_db_url = _resolve_database_url(settings.database_url, settings.backend_dir)

connect_args = (
    {"check_same_thread": False} if resolved_db_url.startswith("sqlite") else {}
)
engine = create_engine(resolved_db_url, echo=False, connect_args=connect_args)


def init_db() -> None:
    """Create all relational tables defined in app.models."""
    # Import models so SQLModel metadata registers every table before create_all.
    import app.models.compliance  # noqa: F401

    SQLModel.metadata.create_all(engine)


def check_db_connection() -> bool:
    """Run a lightweight connectivity check against the configured database."""
    try:
        with Session(engine) as session:
            session.exec(text("SELECT 1"))
        return True
    except Exception:
        return False


def get_session() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLModel session."""
    with Session(engine) as session:
        yield session
