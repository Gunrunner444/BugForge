"""Install the shared outbound HTTP admission ledger.

Revision ID: 029
Revises: 028
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "029"
down_revision: str = "028"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    window = op.create_table(
        "http_rate_window",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("recent_us", sa.JSON, nullable=False),
        sa.Column("blocked_until_us", sa.BigInteger, nullable=False),
    )
    op.bulk_insert(window, [{"id": 1, "recent_us": [], "blocked_until_us": 0}])
    op.create_table(
        "http_request_budgets",
        sa.Column("session_id", sa.String(64), primary_key=True),
        sa.Column("used", sa.Integer, nullable=False),
    )


def downgrade() -> None:
    op.drop_table("http_request_budgets")
    op.drop_table("http_rate_window")
