from __future__ import annotations

import asyncio
import logging
import shutil
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.logging import setup_logging
from app.database import get_db

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    setup_logging(log_level=settings.log_level, use_json=settings.environment == "production")
    logger.info("BugForge API starting up (environment=%s)", settings.environment)
    from app.plugins import get_plugin_catalog

    catalog = get_plugin_catalog()
    logger.info(
        "Plugin catalog ready: languages=%s ai_providers=%s",
        ",".join(catalog.languages.available_ids()),
        ",".join(catalog.ai_providers.available_ids()),
    )
    try:
        from app.database import async_session_factory
        from app.workers.recovery import recover_interrupted_jobs

        async with asyncio.timeout(3):
            async with async_session_factory() as recovery_session:
                await recover_interrupted_jobs(
                    recovery_session,
                    stale_after_seconds=max(0, settings.background_job_recovery_grace_seconds),
                )
    except (OSError, SQLAlchemyError, TimeoutError):
        logger.warning(
            "Startup background-job recovery skipped because the database is unavailable"
        )
    yield
    logger.info("BugForge API shutting down")


app = FastAPI(
    title="BugForge API",
    description=(
        "Evidence-first debugging and authorized security research. "
        "The AI is advisory. ScopeGuard, SafetyController, and human approval "
        "remain authoritative. Version 1.8 includes Phase 8 research intelligence."
    ),
    version="1.8.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

from app.api.v1.router import api_router  # noqa: E402 (after app creation to avoid circular)

app.include_router(api_router, prefix="/api/v1")


@app.get("/health", tags=["Health"])
async def health_check() -> dict[str, str]:
    return {"status": "healthy", "version": settings.version, "environment": settings.environment}


class Readiness(BaseModel):
    status: str
    database: str
    tools: dict[str, bool]


@app.get("/ready", tags=["Health"], response_model=Readiness, responses={503: {"model": Readiness}})
async def readiness(response: Response, db: AsyncSession = Depends(get_db)) -> Readiness:
    """Check database connectivity and report optional executables on this process's PATH."""
    tools = {name: shutil.which(name) is not None for name in ("docker", "forge", "solc")}
    try:
        async with asyncio.timeout(2):
            await db.execute(text("SELECT 1"))
    except (OSError, SQLAlchemyError):
        response.status_code = 503
        return Readiness(status="unavailable", database="unavailable", tools=tools)
    return Readiness(status="ready", database="available", tools=tools)
