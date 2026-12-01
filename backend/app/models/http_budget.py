"""Shared state for outbound HTTP admission. Only the server updates these rows."""

from sqlalchemy import JSON, BigInteger, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class DBHttpRateWindow(Base):
    __tablename__ = "http_rate_window"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    recent_us: Mapped[list[int]] = mapped_column(JSON, nullable=False)
    blocked_until_us: Mapped[int] = mapped_column(BigInteger, nullable=False)


class DBHttpRequestBudget(Base):
    __tablename__ = "http_request_budgets"

    session_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    used: Mapped[int] = mapped_column(Integer, nullable=False)
