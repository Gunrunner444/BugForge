"""Explicit exclusive recovery for interrupted in-process background jobs.

FastAPI ``BackgroundTasks`` execute inside the API worker process and do not
carry durable worker leases. Because an ordinary application startup cannot
prove whether an in-flight row belongs to a live sibling worker or a crashed
process, BugForge NEVER reconciles job rows automatically during startup.

Terminal reconciliation is restricted to an explicit, operator-authorized
exclusive maintenance procedure executed while all API workers are stopped
(``exclusive_workers_stopped=True``). Creation time alone is never treated as
proof that an executing job was abandoned, and queued/pending jobs are not
mistaken for abandoned execution unless explicitly requested.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy import CursorResult, func, select, update
from sqlalchemy.exc import SQLAlchemyError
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
from app.security_testing.approvals import is_ai_operator

logger = logging.getLogger(__name__)

INTERRUPTED_ERROR_MESSAGE = (
    "Job reconciled as interrupted during exclusive maintenance recovery with workers stopped; "
    "inspect state and re-run if needed."
)


class RecoveryAuthorizationError(PermissionError):
    """Raised when job recovery is invoked without exclusive human authorization."""


@dataclass(frozen=True)
class RecoveryTarget:
    model: type[Any]
    executing_statuses: tuple[str, ...]
    queued_statuses: tuple[str, ...] = ()
    failed_status: str = "failed"
    extra_updates: tuple[tuple[str, Any], ...] = ()


@dataclass(frozen=True)
class RecoveryReport:
    """Structured result describing an exclusive recovery run."""

    mode: str
    authorized_by: str
    recovered_at: datetime
    include_queued: bool
    min_inactive_seconds: int
    recovered_counts: dict[str, int] = field(default_factory=dict)
    queued_counts: dict[str, int] = field(default_factory=dict)
    skipped_recent_counts: dict[str, int] = field(default_factory=dict)

    @property
    def total_recovered(self) -> int:
        return sum(self.recovered_counts.values())


RECOVERY_TARGETS: tuple[RecoveryTarget, ...] = (
    RecoveryTarget(Analysis, ("running",), ("pending",)),
    RecoveryTarget(TestRun, ("running",), ("pending",)),
    RecoveryTarget(DebuggingSession, ("running",), ("pending",)),
    RecoveryTarget(TestGenerationSession, ("running",), ("pending",)),
    RecoveryTarget(BugReproductionSession, ("running",), ("pending",)),
    RecoveryTarget(RepairSession, ("running",), ("pending",)),
    RecoveryTarget(
        PatchVerification,
        ("running", "applying", "testing", "analyzing", "comparing"),
        ("pending",),
        failed_status="environment_failed",
        extra_updates=(("verification_decision", "environment_failed"),),
    ),
    RecoveryTarget(
        GitHubDelivery,
        ("preparing", "final_verification", "branch_created", "committing", "pushing"),
        ("pending",),
    ),
    RecoveryTarget(DiscoveryRun, ("running",), ()),
    RecoveryTarget(
        AutonomousAnalysisRun,
        ("screening", "acquiring", "static_analyzing", "ai_analyzing", "finding_validation"),
        ("queued",),
    ),
)


async def inspect_in_flight_jobs(session: AsyncSession) -> dict[str, dict[str, int]]:
    """Read-only summary of executing and queued background jobs per table."""
    summary: dict[str, dict[str, int]] = {}
    for target in RECOVERY_TARGETS:
        model = target.model
        exec_count = int(
            (
                await session.execute(
                    select(func.count())
                    .select_from(model)
                    .where(model.status.in_(target.executing_statuses))
                )
            ).scalar_one()
            or 0
        )
        queued_count = 0
        if target.queued_statuses:
            queued_count = int(
                (
                    await session.execute(
                        select(func.count())
                        .select_from(model)
                        .where(model.status.in_(target.queued_statuses))
                    )
                ).scalar_one()
                or 0
            )
        if exec_count or queued_count:
            summary[model.__tablename__] = {
                "executing": exec_count,
                "queued": queued_count,
            }
    return summary


async def recover_interrupted_jobs(
    session: AsyncSession,
    *,
    exclusive_workers_stopped: bool = False,
    authorized_by: str = "",
    include_queued: bool = False,
    min_inactive_seconds: int = 0,
    now: datetime | None = None,
) -> RecoveryReport:
    """Reconcile orphaned background jobs during exclusive offline maintenance.

    Safety invariants:
    - Requires ``exclusive_workers_stopped=True`` and a non-AI human operator name.
    - Never marks completed, verified, rejected, cancelled, or ``pr_created`` rows.
    - Queued/pending jobs are NOT mistaken for abandoned execution unless
      ``include_queued=True`` is explicitly set.
    - When ``min_inactive_seconds > 0``, evaluates the job's most recent activity
      (``started_at`` and ``updated_at`` when present, falling back to ``created_at``
      only when ``started_at`` is null) rather than ``created_at`` alone, so an old
      queued job that recently started executing is never falsely failed.
    - Any database error rolls back the entire transaction cleanly.
    """
    if not exclusive_workers_stopped:
        raise RecoveryAuthorizationError(
            "Exclusive offline recovery requires exclusive_workers_stopped=True attestation "
            "(all API workers stopped). Automatic startup reconciliation is disabled."
        )
    operator = authorized_by.strip()
    if not operator or is_ai_operator(operator):
        raise RecoveryAuthorizationError(
            "Exclusive job recovery requires a non-AI human operator identity."
        )
    if min_inactive_seconds < 0:
        raise ValueError("min_inactive_seconds must be >= 0")

    moment = now or datetime.now(UTC)
    cutoff = moment - timedelta(seconds=min_inactive_seconds)
    recovered: dict[str, int] = {}
    queued_counts: dict[str, int] = {}
    skipped_recent: dict[str, int] = {}

    try:
        for target in RECOVERY_TARGETS:
            model = target.model
            table_name = model.__tablename__

            if target.queued_statuses and not include_queued:
                q_count = int(
                    (
                        await session.execute(
                            select(func.count())
                            .select_from(model)
                            .where(model.status.in_(target.queued_statuses))
                        )
                    ).scalar_one()
                    or 0
                )
                if q_count > 0:
                    queued_counts[table_name] = q_count

            statuses = (
                target.executing_statuses + target.queued_statuses
                if include_queued
                else target.executing_statuses
            )
            if not statuses:
                continue

            total_matching = int(
                (
                    await session.execute(
                        select(func.count()).select_from(model).where(model.status.in_(statuses))
                    )
                ).scalar_one()
                or 0
            )
            if total_matching == 0:
                continue

            values: dict[str, Any] = {
                "status": target.failed_status,
                "completed_at": moment,
                "error_message": INTERRUPTED_ERROR_MESSAGE,
            }
            for field_name, field_value in target.extra_updates:
                values[field_name] = field_value

            stmt = update(model).where(model.status.in_(statuses))
            if min_inactive_seconds > 0:
                # Never treat created_at alone as proof of abandonment when started_at
                # (or updated_at) shows recent activity.
                activity_ts = func.coalesce(model.started_at, model.created_at)
                stmt = stmt.where(activity_ts <= cutoff)
                if hasattr(model, "updated_at"):
                    stmt = stmt.where(func.coalesce(model.updated_at, activity_ts) <= cutoff)
            stmt = stmt.values(**values)

            result = cast(CursorResult[Any], await session.execute(stmt))
            count = int(result.rowcount or 0)
            if count > 0:
                recovered[table_name] = count
            skipped = total_matching - count
            if skipped > 0:
                skipped_recent[table_name] = skipped

        if recovered:
            await session.commit()
            logger.warning(
                "Exclusive job recovery completed by %s: recovered=%s queued=%s skipped_recent=%s",
                operator,
                recovered,
                queued_counts,
                skipped_recent,
            )
    except SQLAlchemyError:
        await session.rollback()
        raise

    return RecoveryReport(
        mode="exclusive_offline",
        authorized_by=operator,
        recovered_at=moment,
        include_queued=include_queued,
        min_inactive_seconds=min_inactive_seconds,
        recovered_counts=recovered,
        queued_counts=queued_counts,
        skipped_recent_counts=skipped_recent,
    )


async def _cli_main(args: argparse.Namespace) -> int:
    from app.database import async_session_factory

    async with async_session_factory() as session:
        if args.inspect_only:
            print(await inspect_in_flight_jobs(session))
            return 0
        report = await recover_interrupted_jobs(
            session,
            exclusive_workers_stopped=args.exclusive_workers_stopped,
            authorized_by=args.operator,
            include_queued=args.include_queued,
            min_inactive_seconds=args.min_inactive_seconds,
        )
        print(report)
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Inspect or reconcile interrupted background jobs while all workers are stopped."
    )
    parser.add_argument(
        "--inspect-only",
        action="store_true",
        help="Read-only inspection of executing and queued jobs.",
    )
    parser.add_argument(
        "--exclusive-workers-stopped",
        action="store_true",
        help="Attest that all BugForge API workers are stopped before reconciling jobs.",
    )
    parser.add_argument(
        "--operator",
        default="",
        help="Non-AI human operator identity authorizing reconciliation.",
    )
    parser.add_argument(
        "--include-queued",
        action="store_true",
        help="Also reconcile pending/queued jobs (default: executing jobs only).",
    )
    parser.add_argument(
        "--min-inactive-seconds",
        type=int,
        default=0,
        help="Optional inactivity guard based on started_at/updated_at (default: 0).",
    )
    return asyncio.run(_cli_main(parser.parse_args()))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
