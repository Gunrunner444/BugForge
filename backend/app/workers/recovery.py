"""Startup reconciliation for interrupted in-process background jobs.

FastAPI ``BackgroundTasks`` run inside the API worker process and do not survive
a crash or restart. Reconciling orphaned in-flight rows on startup ensures that
jobs interrupted mid-execution transition honestly to a failed terminal state
instead of remaining stuck in ``pending`` / ``running`` indefinitely.

In multi-worker deployments, ``stale_after_seconds`` prevents a starting worker
from marking recently started jobs on sibling workers as interrupted.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy import CursorResult, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.analysis import Analysis
from app.models.debugging import DebuggingSession
from app.models.discovery import AutonomousAnalysisRun, DiscoveryRun
from app.models.github import GitHubDelivery
from app.models.repair import RepairSession
from app.models.reproduction import BugReproductionSession
from app.models.test_generation import TestGenerationSession
from app.models.test_run import TestRun
from app.models.verification import PatchVerification

logger = logging.getLogger(__name__)

INTERRUPTED_ERROR_MESSAGE = (
    "Job interrupted by server restart before completion; inspect state and re-run if needed."
)


@dataclass(frozen=True)
class RecoveryTarget:
    model: type[Any]
    in_flight_statuses: tuple[str, ...]
    failed_status: str = "failed"
    extra_updates: tuple[tuple[str, Any], ...] = ()


RECOVERY_TARGETS: tuple[RecoveryTarget, ...] = (
    RecoveryTarget(Analysis, ("pending", "running")),
    RecoveryTarget(TestRun, ("pending", "running")),
    RecoveryTarget(DebuggingSession, ("pending", "running")),
    RecoveryTarget(TestGenerationSession, ("pending", "running")),
    RecoveryTarget(BugReproductionSession, ("pending", "running")),
    RecoveryTarget(RepairSession, ("pending", "running")),
    RecoveryTarget(
        PatchVerification,
        ("pending", "running", "applying", "testing", "analyzing", "comparing"),
        failed_status="environment_failed",
        extra_updates=(("verification_decision", "environment_failed"),),
    ),
    RecoveryTarget(
        GitHubDelivery,
        ("pending", "preparing", "final_verification", "branch_created", "committing", "pushing"),
    ),
    RecoveryTarget(DiscoveryRun, ("running",)),
    RecoveryTarget(
        AutonomousAnalysisRun,
        (
            "queued",
            "screening",
            "acquiring",
            "static_analyzing",
            "ai_analyzing",
            "finding_validation",
        ),
    ),
)


async def recover_interrupted_jobs(
    session: AsyncSession,
    *,
    stale_after_seconds: int = 300,
    now: datetime | None = None,
) -> dict[str, int]:
    """Mark stale in-flight background jobs as failed/interrupted.

    Never modifies completed, verified, rejected, cancelled, or pr_created rows.
    Returns a mapping of table name to count of reconciled rows for tables with
    at least one recovered row.
    """
    if stale_after_seconds < 0:
        raise ValueError("stale_after_seconds must be >= 0")

    moment = now or datetime.now(UTC)
    cutoff = moment - timedelta(seconds=stale_after_seconds)
    recovered: dict[str, int] = {}

    for target in RECOVERY_TARGETS:
        model = target.model
        values: dict[str, Any] = {
            "status": target.failed_status,
            "completed_at": moment,
            "error_message": INTERRUPTED_ERROR_MESSAGE,
        }
        for field_name, field_value in target.extra_updates:
            values[field_name] = field_value

        stmt = update(model).where(model.status.in_(target.in_flight_statuses))
        if stale_after_seconds > 0:
            stmt = stmt.where(model.created_at <= cutoff)
        stmt = stmt.values(**values)

        result = cast(CursorResult[Any], await session.execute(stmt))
        count = int(result.rowcount or 0)
        if count > 0:
            recovered[model.__tablename__] = count

    if recovered:
        await session.commit()
        logger.warning("Reconciled interrupted background jobs on startup: %s", recovered)
    return recovered
