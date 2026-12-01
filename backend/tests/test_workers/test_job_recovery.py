"""Work Package G — Startup recovery tests for interrupted BackgroundTasks."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models.analysis import Analysis
from app.models.base import Base
from app.models.discovery import DiscoveryRun
from app.models.github import GitHubDelivery, GitHubRepository
from app.models.project import Project
from app.models.repair import PatchCandidate, RepairSession
from app.models.test_run import TestRun as DBTestRun
from app.models.verification import PatchVerification
from app.workers.recovery import INTERRUPTED_ERROR_MESSAGE, recover_interrupted_jobs


@pytest.mark.asyncio
async def test_recover_interrupted_jobs_reconciles_stale_and_preserves_terminal_and_fresh(
    tmp_path: Path,
) -> None:
    isolated_engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with isolated_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(isolated_engine, expire_on_commit=False)

    try:
        async with session_factory() as db_session:
            await _exercise_recovery_scenarios(db_session, tmp_path)
    finally:
        await isolated_engine.dispose()


async def _exercise_recovery_scenarios(db_session, tmp_path: Path) -> None:
    now = datetime.now(UTC)
    stale_time = now - timedelta(minutes=15)
    fresh_time = now - timedelta(seconds=10)

    project = Project(name="wp-g-recovery", repository_path=str(tmp_path))
    db_session.add(project)
    await db_session.flush()

    gh_repo = GitHubRepository(
        project_id=project.id,
        owner="acme",
        repo="fixture",
        default_branch="main",
        html_url="https://github.com/acme/fixture",
    )
    stale_analysis = Analysis(
        project_id=project.id,
        repository_path=str(tmp_path),
        status="running",
        created_at=stale_time,
    )
    fresh_analysis = Analysis(
        project_id=project.id,
        repository_path=str(tmp_path),
        status="running",
        created_at=fresh_time,
    )
    completed_analysis = Analysis(
        project_id=project.id,
        repository_path=str(tmp_path),
        status="completed",
        created_at=stale_time,
        completed_at=stale_time,
    )
    stale_test_run = DBTestRun(
        project_id=project.id,
        status="pending",
        created_at=stale_time,
    )
    repair = RepairSession(
        project_id=project.id,
        status="completed",
        created_at=stale_time,
    )
    db_session.add_all(
        [gh_repo, stale_analysis, fresh_analysis, completed_analysis, stale_test_run, repair]
    )
    await db_session.flush()

    candidate_stale = PatchCandidate(session_id=repair.id)
    candidate_verified = PatchCandidate(session_id=repair.id)
    db_session.add_all([candidate_stale, candidate_verified])
    await db_session.flush()

    stale_verification = PatchVerification(
        candidate_id=candidate_stale.id,
        session_id=repair.id,
        project_id=project.id,
        status="testing",
        created_at=stale_time,
    )
    verified_verification = PatchVerification(
        candidate_id=candidate_verified.id,
        session_id=repair.id,
        project_id=project.id,
        status="verified",
        verification_decision="verified",
        created_at=stale_time,
        completed_at=stale_time,
    )
    db_session.add_all([stale_verification, verified_verification])
    await db_session.flush()

    stale_delivery = GitHubDelivery(
        project_id=project.id,
        github_repository_id=gh_repo.id,
        candidate_id=candidate_stale.id,
        verification_id=stale_verification.id,
        owner="acme",
        repo="fixture",
        base_branch="main",
        delivery_branch="bugforge/fix-1",
        verified_patch_hash="a" * 64,
        status="pushing",
        created_at=stale_time,
    )
    pr_created_delivery = GitHubDelivery(
        project_id=project.id,
        github_repository_id=gh_repo.id,
        candidate_id=candidate_verified.id,
        verification_id=verified_verification.id,
        owner="acme",
        repo="fixture",
        base_branch="main",
        delivery_branch="bugforge/fix-2",
        verified_patch_hash="b" * 64,
        status="pr_created",
        created_at=stale_time,
    )
    stale_discovery = DiscoveryRun(
        status="running",
        created_at=stale_time,
    )
    db_session.add_all([stale_delivery, pr_created_delivery, stale_discovery])
    await db_session.commit()

    summary = await recover_interrupted_jobs(db_session, stale_after_seconds=300, now=now)
    assert summary == {
        "analyses": 1,
        "test_runs": 1,
        "patch_verifications": 1,
        "github_deliveries": 1,
        "discovery_runs": 1,
    }

    # Verify stale in-flight records moved to honest terminal failure states.
    refreshed_stale = (
        await db_session.execute(select(Analysis).where(Analysis.id == stale_analysis.id))
    ).scalar_one()
    assert refreshed_stale.status == "failed"
    assert refreshed_stale.error_message == INTERRUPTED_ERROR_MESSAGE
    assert refreshed_stale.completed_at is not None

    refreshed_ver = (
        await db_session.execute(
            select(PatchVerification).where(PatchVerification.id == stale_verification.id)
        )
    ).scalar_one()
    assert refreshed_ver.status == "environment_failed"
    assert refreshed_ver.verification_decision == "environment_failed"

    refreshed_delivery = (
        await db_session.execute(
            select(GitHubDelivery).where(GitHubDelivery.id == stale_delivery.id)
        )
    ).scalar_one()
    assert refreshed_delivery.status == "failed"

    # Verify fresh in-flight jobs and terminal jobs were NEVER modified.
    refreshed_fresh = (
        await db_session.execute(select(Analysis).where(Analysis.id == fresh_analysis.id))
    ).scalar_one()
    assert refreshed_fresh.status == "running"

    refreshed_done = (
        await db_session.execute(select(Analysis).where(Analysis.id == completed_analysis.id))
    ).scalar_one()
    assert refreshed_done.status == "completed"

    refreshed_verified = (
        await db_session.execute(
            select(PatchVerification).where(PatchVerification.id == verified_verification.id)
        )
    ).scalar_one()
    assert refreshed_verified.status == "verified"
    assert refreshed_verified.verification_decision == "verified"

    refreshed_pr = (
        await db_session.execute(
            select(GitHubDelivery).where(GitHubDelivery.id == pr_created_delivery.id)
        )
    ).scalar_one()
    assert refreshed_pr.status == "pr_created"

    # With stale_after_seconds=0 (single-worker forced recovery), fresh job is also reconciled.
    forced = await recover_interrupted_jobs(db_session, stale_after_seconds=0, now=now)
    assert forced == {"analyses": 1}


@pytest.mark.asyncio
async def test_recover_interrupted_jobs_rejects_negative_grace_window(db_session) -> None:
    with pytest.raises(ValueError, match="stale_after_seconds"):
        await recover_interrupted_jobs(db_session, stale_after_seconds=-1)
