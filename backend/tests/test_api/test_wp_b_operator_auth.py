"""Work Package B — Operator authentication and conservative defaults tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from httpx import AsyncClient

from app.core.config import Settings
from app.security_testing.approvals import ApprovalKind, ApprovalState, HumanApprovalGate
from app.security_testing.errors import ApprovalRequiredError, RestrictedActivityError
from tests.conftest import OPERATOR_HEADERS

ZERO_UUID = "00000000-0000-0000-0000-000000000000"

PROTECTED_WORKBENCH_ROUTES: list[tuple[str, str, dict[str, object] | None]] = [
    ("POST", "/api/v1/projects", {"name": "unauth", "repository_path": "/tmp"}),
    ("DELETE", f"/api/v1/projects/{ZERO_UUID}", None),
    ("POST", f"/api/v1/projects/{ZERO_UUID}/analyze", None),
    ("POST", f"/api/v1/projects/{ZERO_UUID}/tests/run", None),
    ("POST", f"/api/v1/projects/{ZERO_UUID}/debug", {}),
    ("POST", f"/api/v1/projects/{ZERO_UUID}/test-generation", {}),
    ("POST", f"/api/v1/projects/{ZERO_UUID}/reproduction", {}),
    ("POST", f"/api/v1/projects/{ZERO_UUID}/repair", {}),
    ("POST", f"/api/v1/repair/{ZERO_UUID}/candidates/{ZERO_UUID}/verify", None),
    ("POST", f"/api/v1/projects/{ZERO_UUID}/github/connect", {"owner": "o", "repo": "r"}),
    ("DELETE", f"/api/v1/projects/{ZERO_UUID}/github", None),
    ("POST", f"/api/v1/projects/{ZERO_UUID}/github/deliver/{ZERO_UUID}", None),
    ("POST", "/api/v1/discovery/run", {"max_pages": 1}),
    ("POST", f"/api/v1/repositories/discovered/{ZERO_UUID}/analyze", {}),
    ("POST", f"/api/v1/autonomous/runs/{ZERO_UUID}/cancel", None),
    ("POST", f"/api/v1/security/projects/{ZERO_UUID}/analyze", None),
    (
        "POST",
        "/api/v1/security-testing/sessions",
        {"project_id": "unauth-session", "mode": "lab", "program_name": "local"},
    ),
    (
        "POST",
        "/api/v1/security-testing/sessions/unauth-session/authorize",
        {"target": "http://127.0.0.1/", "method": "GET", "tool": "browser"},
    ),
]


def test_conservative_execution_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """Release 1.1 requires opt-in for stateful execution and host tool execution."""
    for env_key in (
        "BOUNTY_STATEFUL_EXECUTION",
        "ALLOW_HOST_DISCOVERY_TOOLS",
        "SOLIDITY_HOST_COMPILER",
        "SAFETY_ALLOW_SANDBOX_NETWORK",
    ):
        monkeypatch.delenv(env_key, raising=False)
    fresh = Settings(_env_file=None)
    assert fresh.bounty_stateful_execution is False
    assert fresh.allow_host_discovery_tools is False
    assert fresh.solidity_host_compiler is False
    assert fresh.safety_allow_sandbox_network is False


@pytest.mark.asyncio
@pytest.mark.parametrize(("method", "path", "payload"), PROTECTED_WORKBENCH_ROUTES)
async def test_protected_routes_reject_missing_and_invalid_credentials(
    client: AsyncClient,
    method: str,
    path: str,
    payload: dict[str, object] | None,
) -> None:
    kwargs = {"json": payload} if payload is not None else {}

    missing = await client.request(method, path, **kwargs)
    assert missing.status_code == 401, f"{method} {path} allowed without token"

    wrong = await client.request(
        method,
        path,
        headers={"X-BugForge-Operator-Token": "wrong-token"},
        **kwargs,
    )
    assert wrong.status_code == 401, f"{method} {path} allowed with wrong token"


@pytest.mark.asyncio
async def test_unconfigured_token_and_ai_identity_rejected(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BUGFORGE_OPERATOR_TOKEN", "")
    resp = await client.post(
        "/api/v1/projects",
        headers=OPERATOR_HEADERS,
        json={"name": "no-token-configured", "repository_path": "/tmp"},
    )
    assert resp.status_code == 401

    monkeypatch.setenv("BUGFORGE_OPERATOR_TOKEN", "test-operator-token")
    monkeypatch.setenv("BUGFORGE_OPERATOR_IDENTITY", "assistant")
    ai_resp = await client.post(
        "/api/v1/projects",
        headers=OPERATOR_HEADERS,
        json={"name": "ai-operator", "repository_path": "/tmp"},
    )
    assert ai_resp.status_code == 403


@pytest.mark.asyncio
async def test_authorized_request_and_health_endpoints(
    client: AsyncClient,
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_marker = "super-secret-token-value-999"
    monkeypatch.setenv("BUGFORGE_OPERATOR_TOKEN", secret_marker)
    monkeypatch.setenv("BUGFORGE_OPERATOR_IDENTITY", "alice")

    # Health and readiness remain public and never leak credentials.
    health = await client.get("/health")
    assert health.status_code == 200
    assert secret_marker not in health.text

    ready = await client.get("/ready")
    assert ready.status_code == 200
    assert secret_marker not in ready.text
    assert set(ready.json().keys()) == {"status", "database", "tools"}

    # Authorized project creation and deletion succeed with the configured token.
    created = await client.post(
        "/api/v1/projects",
        headers={"X-BugForge-Operator-Token": secret_marker},
        json={"name": f"wp-b-auth-{uuid4().hex[:8]}", "repository_path": str(tmp_path)},
    )
    assert created.status_code == 201
    project_id = created.json()["id"]

    # Revoking/rotating the token immediately invalidates the old credential.
    monkeypatch.setenv("BUGFORGE_OPERATOR_TOKEN", "rotated-operator-token")
    stale_delete = await client.delete(
        f"/api/v1/projects/{project_id}",
        headers={"X-BugForge-Operator-Token": secret_marker},
    )
    assert stale_delete.status_code == 401

    valid_delete = await client.delete(
        f"/api/v1/projects/{project_id}",
        headers={"X-BugForge-Operator-Token": "rotated-operator-token"},
    )
    assert valid_delete.status_code == 204


def test_revoked_and_expired_approvals_are_rejected() -> None:
    gate = HumanApprovalGate()

    # AI operator cannot grant approvals.
    with pytest.raises(RestrictedActivityError):
        gate.grant(ApprovalKind.SUBMIT_HACKERONE_REPORT, operator="assistant")

    # Active approval works until denied/revoked.
    gate.grant(
        ApprovalKind.SUBMIT_HACKERONE_REPORT,
        operator="alice",
        expires_at=datetime.now(UTC) + timedelta(minutes=30),
    )
    assert gate.is_granted(ApprovalKind.SUBMIT_HACKERONE_REPORT) is True
    gate.deny(ApprovalKind.SUBMIT_HACKERONE_REPORT, operator="alice", note="revoked")
    assert gate.is_granted(ApprovalKind.SUBMIT_HACKERONE_REPORT) is False
    assert gate.state_of(ApprovalKind.SUBMIT_HACKERONE_REPORT) is ApprovalState.DENIED
    with pytest.raises(ApprovalRequiredError):
        gate.require(ApprovalKind.SUBMIT_HACKERONE_REPORT)

    # Expired approval is rejected even if never explicitly revoked.
    gate.grant(
        ApprovalKind.START_LIVE_SCAN,
        operator="alice",
        expires_at=datetime.now(UTC) - timedelta(seconds=1),
    )
    assert gate.is_granted(ApprovalKind.START_LIVE_SCAN) is False
    assert gate.state_of(ApprovalKind.START_LIVE_SCAN) is ApprovalState.MISSING
    with pytest.raises(ApprovalRequiredError):
        gate.require(ApprovalKind.START_LIVE_SCAN)
