"""Shared database admission. All attempts reserve synthetic counters without transport."""

import asyncio
import os

import pytest
from sqlalchemy import insert, update
from sqlalchemy.ext.asyncio import create_async_engine

from app.models.http_budget import DBHttpRateWindow, DBHttpRequestBudget
from app.security_testing.errors import SafetyLimitExceededError
from app.security_testing.safety import SafetyLimits
from app.security_testing.shared_rate import reserve_http_request


@pytest.mark.parametrize("backend", ["sqlite", "postgres"])
async def test_contenders_restart_and_session_budget(tmp_path, backend):
    url = f"sqlite+aiosqlite:///{tmp_path / 'budget.sqlite3'}"
    if backend == "postgres":
        url = os.environ.get("BUGFORGE_HTTP_BUDGET_TEST_URL", "")
        if not url:
            pytest.skip("Set BUGFORGE_HTTP_BUDGET_TEST_URL to a new, empty, disposable database")
    engine = create_async_engine(url)
    # No drops: require a fresh database to avoid altering pre-existing records.
    async with engine.begin() as conn:
        await conn.run_sync(DBHttpRateWindow.__table__.create)
        await conn.run_sync(DBHttpRequestBudget.__table__.create)
        await conn.execute(insert(DBHttpRateWindow).values(id=1, recent_us=[], blocked_until_us=0))

    # A fractional rate keeps this test independent of scheduling latency.
    limits = SafetyLimits(requests_per_second=0.001, max_requests=1)
    try:
        results = await asyncio.gather(
            *(
                reserve_http_request(engine, session_id=str(i), limits=limits, lab=False)
                for i in range(12)
            ),
            return_exceptions=True,
        )
        winners = [i for i, result in enumerate(results) if result is None]
        assert len(winners) == 1
        assert sum(isinstance(r, SafetyLimitExceededError) for r in results) == 11
    finally:
        await engine.dispose()
    restarted = create_async_engine(url)
    try:
        with pytest.raises(SafetyLimitExceededError, match="rate limit"):
            await reserve_http_request(restarted, session_id="different", limits=limits, lab=False)
        async with restarted.begin() as conn:
            await conn.execute(update(DBHttpRateWindow).values(recent_us=[], blocked_until_us=0))
        with pytest.raises(SafetyLimitExceededError, match="session budget"):
            await reserve_http_request(
                restarted, session_id=str(winners[0]), limits=limits, lab=False
            )
    finally:
        await restarted.dispose()


async def test_absent_schema_fails_closed(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'empty.db'}")
    try:
        with pytest.raises(SafetyLimitExceededError, match="database unavailable"):
            await reserve_http_request(
                engine, session_id="fixture", limits=SafetyLimits(), lab=False
            )
    finally:
        await engine.dispose()


def test_fractional_local_preflight_preserves_full_window():
    from app.security_testing.rate_limit import RateLimiter

    now = 0.0
    limiter = RateLimiter(SafetyLimits(requests_per_second=0.25), monotonic=lambda: now)
    assert limiter.acquire().allowed
    now = 2
    assert not limiter.acquire().allowed
    now = 4
    assert limiter.acquire().allowed


async def test_missing_seed_stops_transport(monkeypatch, tmp_path):
    from app.security_testing import http_client
    from app.security_testing.engine import SecurityTestEngine

    empty = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'unseeded.db'}")
    async with empty.begin() as conn:
        await conn.run_sync(DBHttpRateWindow.__table__.create)
        await conn.run_sync(DBHttpRequestBudget.__table__.create)
    monkeypatch.setattr(http_client, "reserve_http_request", reserve_http_request)
    monkeypatch.setattr(http_client, "http_budget_engine", empty)

    async def transport_forbidden(*args, **kwargs):
        pytest.fail("HTTP transport called after admission failed")

    monkeypatch.setattr(http_client.httpx.AsyncClient, "request", transport_forbidden)
    session = SecurityTestEngine.lab(allow_active_testing=True)
    try:
        with pytest.raises(SafetyLimitExceededError, match="database unavailable"):
            await session.http("fixture").request("GET", "http://localhost/")
    finally:
        await empty.dispose()


@pytest.mark.parametrize("rate", [float("nan"), float("inf"), 0, -1, 5e-324])
def test_invalid_rate_denied(rate):
    from app.security_testing.rate_limit import RateLimiter

    assert not RateLimiter(SafetyLimits(requests_per_second=rate)).acquire().allowed


async def test_revocation_during_admission_stops_transport(monkeypatch):
    from app.security_testing import http_client
    from app.security_testing.approvals import ApprovalKind
    from app.security_testing.engine import SecurityTestEngine
    from app.security_testing.errors import ApprovalRequiredError

    session = SecurityTestEngine.lab(allow_active_testing=True)
    kind = ApprovalKind.ENABLE_FUZZING
    session.grant(kind, operator="fixture")

    async def revoke_during_reservation(*args, **kwargs):
        session.approvals.deny(kind, operator="fixture")

    async def transport_forbidden(*args, **kwargs):
        pytest.fail("HTTP transport called after revocation")

    monkeypatch.setattr(http_client, "reserve_http_request", revoke_during_reservation)
    monkeypatch.setattr(http_client.httpx.AsyncClient, "request", transport_forbidden)
    with pytest.raises(ApprovalRequiredError):
        await session.http("fuzzer").request("GET", "http://localhost/")


@pytest.mark.parametrize("bad_session", ["", "x" * 65])
async def test_invalid_session_id_fails_closed(tmp_path, bad_session):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'session_id.db'}")
    try:
        with pytest.raises(SafetyLimitExceededError, match="session id"):
            await reserve_http_request(
                engine, session_id=bad_session, limits=SafetyLimits(), lab=False
            )
    finally:
        await engine.dispose()


@pytest.mark.parametrize("backend", ["sqlite", "postgres"])
async def test_mixed_workers_share_window_and_session_budget(tmp_path, backend):
    """Two independent worker engines with different limits share the same ledger."""
    url = f"sqlite+aiosqlite:///{tmp_path / 'mixed.sqlite3'}"
    if backend == "postgres":
        url = os.environ.get("BUGFORGE_MIXED_WORKERS_TEST_URL", "")
        if not url:
            pytest.skip("Set BUGFORGE_MIXED_WORKERS_TEST_URL to a new, empty, disposable database")
    bootstrap = create_async_engine(url)
    try:
        async with bootstrap.begin() as conn:
            await conn.run_sync(DBHttpRateWindow.__table__.create)
            await conn.run_sync(DBHttpRequestBudget.__table__.create)
            await conn.execute(
                insert(DBHttpRateWindow).values(id=1, recent_us=[], blocked_until_us=0)
            )
    finally:
        await bootstrap.dispose()

    worker_a = create_async_engine(url)
    worker_b = create_async_engine(url)
    try:
        # Worker A requests a fractional rate (0.001 rps -> blocks window for 1000s).
        # Worker B uses a higher lab rate (10 rps) on the same DB and must still be blocked.
        slow_limits = SafetyLimits(requests_per_second=0.001, max_requests=2)
        fast_limits = SafetyLimits(requests_per_second=10.0, max_requests=2)
        await reserve_http_request(
            worker_a, session_id="shared-sess", limits=slow_limits, lab=False
        )
        with pytest.raises(SafetyLimitExceededError, match="rate limit"):
            await reserve_http_request(
                worker_b, session_id="other-sess", limits=fast_limits, lab=True
            )

        # Clear the sliding window; now verify shared session_id budget spans both workers.
        async with worker_a.begin() as conn:
            await conn.execute(update(DBHttpRateWindow).values(recent_us=[], blocked_until_us=0))
        await reserve_http_request(worker_b, session_id="shared-sess", limits=fast_limits, lab=True)
        # shared-sess has now used 2/2 across worker_a (1) + worker_b (1).
        with pytest.raises(SafetyLimitExceededError, match="session budget"):
            await reserve_http_request(
                worker_a, session_id="shared-sess", limits=fast_limits, lab=True
            )
    finally:
        await worker_a.dispose()
        await worker_b.dispose()


def test_fuzzer_redirect_and_snapshot_reflect_revocation():
    from app.security_testing.approvals import ApprovalKind
    from app.security_testing.engine import SecurityTestEngine

    engine = SecurityTestEngine.lab(allow_active_testing=True)
    engine.grant(ApprovalKind.ENABLE_FUZZING, operator="operator")
    assert engine.snapshot()["fuzzing_enabled"] is True
    assert engine.authorize("http://localhost/", tool="fuzzer_redirect").allowed
    engine.approvals.deny(ApprovalKind.ENABLE_FUZZING, operator="operator")
    assert engine.snapshot()["fuzzing_enabled"] is False
    assert not engine.authorize("http://localhost/", tool="fuzzer_redirect").allowed
