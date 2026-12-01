"""Persist HTTP admission before transport, using the application database clock."""

from __future__ import annotations

import math

from sqlalchemy import func, insert, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from app.models.http_budget import DBHttpRateWindow, DBHttpRequestBudget
from app.security_testing.errors import SafetyLimitExceededError
from app.security_testing.safety import SafetyLimits

_SECOND_US = 1_000_000


async def reserve_http_request(
    engine: AsyncEngine, *, session_id: str, limits: SafetyLimits, lab: bool
) -> None:
    """Serialize sliding-window and session accounting across all application workers."""
    ceiling = SafetyLimits.lab() if lab else SafetyLimits.conservative()
    rate = min(limits.requests_per_second, ceiling.requests_per_second)
    capacity = min(limits.max_requests, ceiling.max_requests)
    if not session_id or len(session_id) > 64:
        raise SafetyLimitExceededError("Invalid HTTP admission session id")
    if not math.isfinite(rate) or rate <= 0 or capacity < 1:
        raise SafetyLimitExceededError("Invalid HTTP admission limits")

    window = DBHttpRateWindow
    budgets = DBHttpRequestBudget
    try:
        async with engine.begin() as conn:
            # An UPDATE locks this singleton on PostgreSQL and takes the SQLite write lock.
            # The row must come from the migration. Never recreate lost budget state here.
            await conn.execute(update(window).where(window.id == 1).values(id=1))
            row = (await conn.execute(select(window).where(window.id == 1))).one()
            if conn.dialect.name == "postgresql":
                clock = func.extract("epoch", func.clock_timestamp()) * _SECOND_US
            elif conn.dialect.name == "sqlite":
                clock = (func.julianday("now") - 2440587.5) * 86400 * _SECOND_US
            else:
                raise SafetyLimitExceededError("Unsupported HTTP admission database")
            now = int((await conn.execute(select(clock))).scalar_one())
            recent = row.recent_us
            if (
                not isinstance(recent, list)
                or len(recent) > SafetyLimits.lab().requests_per_second
                or any(type(t) is not int or t < 0 for t in recent)
                or recent != sorted(recent)
                or (recent and recent[-1] > now)
                or type(row.blocked_until_us) is not int
                or row.blocked_until_us < 0
            ):
                raise SafetyLimitExceededError("Invalid HTTP admission ledger")
            duration = _SECOND_US if rate >= 1 else math.ceil(_SECOND_US / rate)
            if now < row.blocked_until_us or sum(now - t < duration for t in recent) >= max(
                1, int(rate)
            ):
                raise SafetyLimitExceededError("Shared HTTP rate limit exceeded")
            used = (
                await conn.execute(select(budgets.used).where(budgets.session_id == session_id))
            ).scalar_one_or_none()
            if used is not None and (used < 0 or used >= capacity):
                raise SafetyLimitExceededError("Shared HTTP session budget exhausted")
            if used is None:
                await conn.execute(insert(budgets).values(session_id=session_id, used=1))
            else:
                await conn.execute(
                    update(budgets).where(budgets.session_id == session_id).values(used=used + 1)
                )
            retained = [t for t in recent if now - t < _SECOND_US]
            await conn.execute(
                update(window)
                .where(window.id == 1)
                .values(
                    recent_us=[*retained, now],
                    blocked_until_us=now + duration if rate < 1 else 0,
                )
            )
    except (SQLAlchemyError, OverflowError, ValueError, TypeError):
        raise SafetyLimitExceededError("HTTP admission database unavailable or invalid") from None
