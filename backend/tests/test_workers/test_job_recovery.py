"""Work Package A (R11-01) — Exclusive background job recovery tests."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.main import app, lifespan
from app.models.analysis import Analysis
from app.models.base import Base
from app.models.discovery import AutonomousAnalysisRun, DiscoveryRun
from app.models.github import GitHubDelivery, GitHubRepository
from app.models.project import Project
from app.models.repair import PatchCandidate, RepairSession
from app.models.test_run import TestRun as DBTestRun
from app.models.verification import PatchVerification
from app.workers.recovery import (
    INTERRUPTED_ERROR_MESSAGE,
    RecoveryAuthorizationError,
    inspect_in_flight_jobs,
    recover_interrupted_jobs,
)


async def _make_isolated_db():
    eng = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return eng, async_sessionmaker(eng, expire_on_commit=False)


@pytest.mark.asyncio
async def test_r11_01_old_job_recently_started_is_never_marked_failed(tmp_path: Path) -> None:
    """Reproduces and proves the R11-01 fix: creation time alone never proves abandonment."""
    eng, factory = await _make_isolated_db()
    now = datetime.now(UTC)
    try:
        async with factory() as session:
            project = Project(name="r11-01-old-started", repository_path=str(tmp_path))
            session.add(project)
            await session.flush()

            # Created 20 minutes ago, but just started executing right now.
            old_but_active = Analysis(
                project_id=project.id,
                repository_path=str(tmp_path),
                status="running",
                created_at=now - timedelta(minutes=20),
                started_at=now,
            )
            # Truly inactive orphan started 20 minutes ago.
            stale_orphan = Analysis(
                project_id=project.id,
                repository_path=str(tmp_path),
                status="running",
                created_at=now - timedelta(minutes=25),
                started_at=now - timedelta(minutes=20),
            )
            session.add_all([old_but_active, stale_orphan])
            await session.commit()

            report = await recover_interrupted_jobs(
                session,
                exclusive_workers_stopped=True,
                authorized_by="alice",
                min_inactive_seconds=300,
                now=now,
            )
            assert report.recovered_counts == {"analyses": 1}
            assert report.skipped_recent_counts == {"analyses": 1}
            assert report.total_recovered == 1
            assert report.authorized_by == "alice"

            refreshed_active = (
                await session.execute(select(Analysis).where(Analysis.id == old_but_active.id))
            ).scalar_one()
            refreshed_orphan = (
                await session.execute(select(Analysis).where(Analysis.id == stale_orphan.id))
            ).scalar_one()
            assert refreshed_active.status == "running"
            assert refreshed_active.error_message is None
            assert refreshed_orphan.status == "failed"
            assert refreshed_orphan.error_message == INTERRUPTED_ERROR_MESSAGE
    finally:
        await eng.dispose()


@pytest.mark.asyncio
async def test_r11_01_ordinary_and_concurrent_startups_never_interrupt_active_jobs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ordinary and overlapping app startups must never corrupt executing or queued jobs."""
    eng, factory = await _make_isolated_db()
    now = datetime.now(UTC)
    try:
        async with factory() as session:
            project = Project(name="r11-01-startup", repository_path=str(tmp_path))
            session.add(project)
            await session.flush()
            active = Analysis(
                project_id=project.id,
                repository_path=str(tmp_path),
                status="running",
                created_at=now - timedelta(minutes=30),
                started_at=now - timedelta(minutes=30),
            )
            queued = DBTestRun(
                project_id=project.id,
                status="pending",
                created_at=now - timedelta(minutes=30),
            )
            session.add_all([active, queued])
            await session.commit()
            active_id, queued_id = active.id, queued.id

        import app.database as db_module

        monkeypatch.setattr(db_module, "async_session_factory", factory)

        async def boot_worker() -> None:
            async with lifespan(app):
                await asyncio.sleep(0.01)

        await asyncio.gather(boot_worker(), boot_worker(), boot_worker())

        async with factory() as session:
            a = (
                await session.execute(select(Analysis).where(Analysis.id == active_id))
            ).scalar_one()
            t = (
                await session.execute(select(DBTestRun).where(DBTestRun.id == queued_id))
            ).scalar_one()
            assert a.status == "running"
            assert t.status == "pending"
    finally:
        await eng.dispose()


@pytest.mark.asyncio
async def test_r11_01_exclusive_recovery_queued_recent_orphan_idempotency_and_terminal_preservation(
    tmp_path: Path,
) -> None:
    """Exclusive offline recovery handles recent orphans, spares queued/terminal rows, and is idempotent."""
    eng, factory = await _make_isolated_db()
    now = datetime.now(UTC)
    recent_time = now - timedelta(seconds=15)
    old_time = now - timedelta(minutes=20)
    try:
        async with factory() as session:
            project = Project(name="r11-01-exclusive", repository_path=str(tmp_path))
            session.add(project)
            await session.flush()

            gh_repo = GitHubRepository(
                project_id=project.id,
                owner="acme",
                repo="fixture",
                default_branch="main",
                html_url="https://github.com/acme/fixture",
            )
            recent_orphan = Analysis(
                project_id=project.id,
                repository_path=str(tmp_path),
                status="running",
                created_at=recent_time,
                started_at=recent_time,
            )
            queued_test = DBTestRun(
                project_id=project.id,
                status="pending",
                created_at=old_time,
            )
            queued_auto = AutonomousAnalysisRun(
                candidate_id=project.id,
                status="queued",
                created_at=old_time,
            )
            completed_analysis = Analysis(
                project_id=project.id,
                repository_path=str(tmp_path),
                status="completed",
                created_at=old_time,
                completed_at=old_time,
            )
            repair = RepairSession(project_id=project.id, status="completed", created_at=old_time)
            session.add_all(
                [gh_repo, recent_orphan, queued_test, queued_auto, completed_analysis, repair]
            )
            await session.flush()

            c1 = PatchCandidate(session_id=repair.id)
            c2 = PatchCandidate(session_id=repair.id)
            session.add_all([c1, c2])
            await session.flush()

            orphan_ver = PatchVerification(
                candidate_id=c1.id,
                session_id=repair.id,
                project_id=project.id,
                status="testing",
                created_at=recent_time,
                started_at=recent_time,
            )
            verified_ver = PatchVerification(
                candidate_id=c2.id,
                session_id=repair.id,
                project_id=project.id,
                status="verified",
                verification_decision="verified",
                created_at=old_time,
                completed_at=old_time,
            )
            session.add_all([orphan_ver, verified_ver])
            await session.flush()

            orphan_delivery = GitHubDelivery(
                project_id=project.id,
                github_repository_id=gh_repo.id,
                candidate_id=c1.id,
                verification_id=orphan_ver.id,
                owner="acme",
                repo="fixture",
                base_branch="main",
                delivery_branch="bugforge/fix-1",
                verified_patch_hash="a" * 64,
                status="pushing",
                created_at=recent_time,
                started_at=recent_time,
            )
            pr_created_delivery = GitHubDelivery(
                project_id=project.id,
                github_repository_id=gh_repo.id,
                candidate_id=c2.id,
                verification_id=verified_ver.id,
                owner="acme",
                repo="fixture",
                base_branch="main",
                delivery_branch="bugforge/fix-2",
                verified_patch_hash="b" * 64,
                status="pr_created",
                created_at=old_time,
            )
            orphan_discovery = DiscoveryRun(
                status="running",
                created_at=recent_time,
                started_at=recent_time,
            )
            session.add_all([orphan_delivery, pr_created_delivery, orphan_discovery])
            await session.commit()

            # Read-only inspection sees executing and queued jobs without mutating them.
            snapshot = await inspect_in_flight_jobs(session)
            assert snapshot["analyses"] == {"executing": 1, "queued": 0}
            assert snapshot["test_runs"] == {"executing": 0, "queued": 1}
            assert snapshot["autonomous_analysis_runs"] == {"executing": 0, "queued": 1}

            # Exclusive recovery with workers stopped reconciles recent executing orphans,
            # while NOT mistaking queued/pending jobs for abandoned execution.
            report = await recover_interrupted_jobs(
                session,
                exclusive_workers_stopped=True,
                authorized_by="alice",
                now=now,
            )
            assert report.mode == "exclusive_offline"
            assert report.recovered_counts == {
                "analyses": 1,
                "patch_verifications": 1,
                "github_deliveries": 1,
                "discovery_runs": 1,
            }
            assert report.queued_counts == {
                "test_runs": 1,
                "autonomous_analysis_runs": 1,
            }
            assert report.total_recovered == 4

            # Verify queued jobs and terminal rows remain untouched.
            assert (
                await session.execute(select(DBTestRun).where(DBTestRun.id == queued_test.id))
            ).scalar_one().status == "pending"
            assert (
                await session.execute(
                    select(AutonomousAnalysisRun).where(AutonomousAnalysisRun.id == queued_auto.id)
                )
            ).scalar_one().status == "queued"
            assert (
                await session.execute(select(Analysis).where(Analysis.id == completed_analysis.id))
            ).scalar_one().status == "completed"
            ver_row = (
                await session.execute(
                    select(PatchVerification).where(PatchVerification.id == orphan_ver.id)
                )
            ).scalar_one()
            assert ver_row.status == "environment_failed"
            assert ver_row.verification_decision == "environment_failed"
            assert (
                await session.execute(
                    select(GitHubDelivery).where(GitHubDelivery.id == pr_created_delivery.id)
                )
            ).scalar_one().status == "pr_created"

            # Repeated recovery is strictly idempotent.
            second = await recover_interrupted_jobs(
                session,
                exclusive_workers_stopped=True,
                authorized_by="alice",
                now=now,
            )
            assert second.recovered_counts == {}
            assert second.total_recovered == 0
            assert second.queued_counts == {"test_runs": 1, "autonomous_analysis_runs": 1}
    finally:
        await eng.dispose()


@pytest.mark.asyncio
async def test_r11_01_authorization_and_db_error_rollback(tmp_path: Path) -> None:
    eng, factory = await _make_isolated_db()
    try:
        async with factory() as session:
            with pytest.raises(RecoveryAuthorizationError, match="exclusive_workers_stopped"):
                await recover_interrupted_jobs(session, authorized_by="alice")
            with pytest.raises(RecoveryAuthorizationError, match="human operator"):
                await recover_interrupted_jobs(
                    session, exclusive_workers_stopped=True, authorized_by=""
                )
            with pytest.raises(RecoveryAuthorizationError, match="human operator"):
                await recover_interrupted_jobs(
                    session, exclusive_workers_stopped=True, authorized_by="assistant"
                )
            with pytest.raises(ValueError, match="min_inactive_seconds"):
                await recover_interrupted_jobs(
                    session,
                    exclusive_workers_stopped=True,
                    authorized_by="alice",
                    min_inactive_seconds=-1,
                )

        # Simulated DB error mid-transaction rolls back cleanly and never commits partial state.
        broken_session = AsyncMock(spec=AsyncSession)
        broken_session.execute = AsyncMock(
            side_effect=OperationalError("UPDATE", {}, Exception("db connection lost"))
        )
        broken_session.rollback = AsyncMock()
        broken_session.commit = AsyncMock()
        with pytest.raises(OperationalError):
            await recover_interrupted_jobs(
                broken_session,
                exclusive_workers_stopped=True,
                authorized_by="alice",
            )
        broken_session.rollback.assert_awaited_once()
        broken_session.commit.assert_not_awaited()
    finally:
        await eng.dispose()
