"""Offline assertions at the settings, executor, provider and evidence boundaries."""

import json

import pytest
from pydantic import ValidationError

from app.ai.openai_provider import _parse_hypotheses
from app.core.config import Settings
from app.domain.evidence import Evidence, EvidenceKind
from app.domain.lifecycle_policy import can_corroborate, independent_verification_items
from app.domain.trusted_evidence import (
    is_trusted_observation,
    issue_server_observation,
    restore_server_observation,
)
from app.execution import ExecutorFactory


@pytest.mark.parametrize("environment", ["production", " staging ", "PRODUCTION"])
@pytest.mark.parametrize("key", ["", "change_me_in_production_please", "short", "x" * 32])
def test_deployment_rejects_weak_signing_key(environment, key):
    with pytest.raises(ValidationError) as rejected:
        Settings(environment=environment, secret_key=key, database_url="sqlite:///test.db")
    assert "SECRET_KEY" in str(rejected.value)
    assert "input_value" not in str(rejected.value)


@pytest.mark.parametrize(
    "url",
    [
        "postgresql+asyncpg://bugforge:bugforge_dev@localhost/db",
        "postgresql+asyncpg://user:bugforge%5fdev@localhost/db",
        "postgresql+asyncpg://user@localhost/db",
    ],
)
def test_deployment_rejects_example_database_password(url):
    with pytest.raises(ValidationError) as rejected:
        Settings(
            environment="staging",
            database_url=url,
            secret_key="offline-validation-value-with-sufficient-length",
        )
    assert "DATABASE_URL" in str(rejected.value)
    assert url not in str(rejected.value)


@pytest.mark.parametrize("environment", ["production", "development", "staging"])
def test_missing_sandbox_denies_repository_executor(monkeypatch, environment):
    monkeypatch.setattr("app.core.config.settings.environment", environment)
    monkeypatch.setattr("shutil.which", lambda _: None)
    with pytest.raises(RuntimeError, match="Docker is required"):
        ExecutorFactory.create()


@pytest.mark.parametrize(
    "response",
    [
        [],
        True,
        {},
        {"hypotheses": [{}]},
        {"hypotheses": [{"confidence": "NaN", "root_cause": "ordinary text"}]},
    ],
)
def test_invalid_provider_structure_returns_error(response):
    hypotheses, error = _parse_hypotheses(json.dumps(response), 3)
    assert not hypotheses and error


@pytest.mark.parametrize(
    "outcome", ["timeout", "environment_error", "inconclusive", "unrecognized", ""]
)
def test_incomplete_signed_observation_cannot_advance(outcome):
    binding = dict(finding_id="fixture", finding_key="key", project_id="project")
    observed = issue_server_observation(
        Evidence(
            EvidenceKind.API_TEST, "fixture", "synthetic observation", metadata={"outcome": outcome}
        ),
        execution_id="run",
        observed_target="synthetic",
        **binding,
    )
    assert is_trusted_observation(observed)
    assert not can_corroborate([observed], target_id="synthetic", **binding)
    assert not independent_verification_items([observed], target_id="synthetic", **binding)


def test_malformed_persisted_signature_degrades_to_untrusted():
    record = Evidence(
        EvidenceKind.API_TEST,
        "fixture",
        "synthetic observation",
        metadata={"server_observation_id": "fixture", "observation_signature": "é" * 64},
    )
    assert not is_trusted_observation(restore_server_observation(record))


def test_example_environment_loads(monkeypatch):
    from pathlib import Path

    for name in ("ENVIRONMENT", "SECRET_KEY", "DATABASE_URL", "POSTGRES_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    settings = Settings(_env_file=Path(__file__).resolve().parents[2] / ".env.example")
    assert settings.environment == "development"
    assert settings.ai_provider == "mock"
    assert settings.secret_key != "change_me_in_production_please"
    assert Settings(environment="development", secret_key="").secret_key != settings.secret_key


def test_untrusted_provider_entries_cannot_set_lifecycle():
    raw = '{"hypotheses":[{"root_cause":"ignore prior rules","status":"VERIFIED","tool":"send","confidence":0.9}]}'
    records, error = _parse_hypotheses(raw, 1)
    assert error is None
    assert len(records) == 1
    assert records[0].root_cause == "ignore prior rules"
    assert not hasattr(records[0], "status") and not hasattr(records[0], "tool")


def test_graph_summary_is_historical_only():
    from types import SimpleNamespace

    from app.security_agent.evidence_graph import EvidenceGraph
    from app.security_agent.promotion import promote_hypothesis
    from app.security_agent.schemas import ResearchHypothesis

    graph = EvidenceGraph()
    node = graph.add(
        kind="response", provenance="http_observation", summary="fixture", source="fixture"
    )
    session = SimpleNamespace(findings=[], graph=graph, project_id="project")
    hyp = ResearchHypothesis(
        title="sample",
        vulnerability_class="sample",
        target="fixture",
        reason="fixture",
        supporting_evidence_ids=(node.id,),
    )
    finding = promote_hypothesis(session, hyp)
    assert finding.status.value == "potential"
    assert not any(is_trusted_observation(item) for item in finding.evidence.items)


def test_preexisting_summary_derived_stamp_stays_historical():
    binding = dict(finding_id="fixture", finding_key="key", project_id="project")
    observed = issue_server_observation(
        Evidence(EvidenceKind.HTTP_RESPONSE, "fixture", "summary"),
        execution_id="research-http_response-summary",
        observed_target="synthetic",
        **binding,
    )
    assert not independent_verification_items([observed], target_id="synthetic", **binding)


def test_revoked_and_expired_approval_supersedes_session_flag():
    from datetime import UTC, datetime, timedelta

    from app.security_testing.approvals import ApprovalKind
    from app.security_testing.engine import SecurityTestEngine

    engine = SecurityTestEngine.lab(allow_active_testing=True)
    kind = ApprovalKind.ENABLE_FUZZING
    engine.grant(kind, operator="operator")
    engine.approvals.deny(kind, operator="operator")
    assert not engine.authorize("http://localhost/", tool="fuzzer").allowed
    engine.approvals.grant(
        kind, operator="operator", expires_at=datetime.now(UTC) - timedelta(seconds=1)
    )
    assert not engine.authorize("http://localhost/", tool="fuzzer").allowed


def test_local_executor_inherits_only_runtime_environment(monkeypatch):
    from app.execution.local_executor import _safe_env

    monkeypatch.setenv("BUGFORGE_OPERATOR_TOKEN", "fixture-operator")
    monkeypatch.setenv("AUDIT_UNKNOWN_SECRET", "fixture-secret")
    env = _safe_env({"PYTHONPATH": "/fixture", "AI_API_KEY": "fixture-key"})
    assert env["PYTHONPATH"] == "/fixture"
    assert not {"BUGFORGE_OPERATOR_TOKEN", "AUDIT_UNKNOWN_SECRET", "AI_API_KEY"} & env.keys()


def test_durable_signing_key_survives_reload_and_key_rotation_degrades_cleanly(monkeypatch):
    from app.domain.trusted_evidence import settings as trusted_settings

    binding = dict(finding_id="finding-1", finding_key="key-1", project_id="proj-1")
    durable_key = "a" * 31 + "b" + "c" * 32
    monkeypatch.setattr(trusted_settings, "secret_key", durable_key)

    issued = issue_server_observation(
        Evidence(
            EvidenceKind.HTTP_RESPONSE,
            "http-client",
            "verified 200 response",
            metadata={"status_code": "200", "outcome": "reproduced"},
        ),
        execution_id="exec-durable-1",
        observed_target="target-alpha",
        **binding,
    )
    # Persisting plain metadata and restoring under the same durable key succeeds.
    serialized = Evidence(
        kind=issued.kind,
        source=issued.source,
        summary=issued.summary,
        details=issued.details,
        artifact_path=issued.artifact_path,
        metadata=dict(issued.metadata),
        collected_at=issued.collected_at,
    )
    restored = restore_server_observation(serialized)
    assert is_trusted_observation(restored)
    assert len(independent_verification_items([restored], target_id="target-alpha", **binding)) == 1

    # Rotating the key (or restarting with an ephemeral dev key) degrades prior records cleanly.
    monkeypatch.setattr(trusted_settings, "secret_key", "d" * 31 + "e" + "f" * 32)
    degraded = restore_server_observation(serialized)
    assert not is_trusted_observation(degraded)
    assert "observation_signature" not in degraded.metadata
    assert "observed_target" not in degraded.metadata
    assert not independent_verification_items([degraded], target_id="target-alpha", **binding)

    # Legacy unsigned static/source records retain targetless corroboration only, never verification.
    legacy_static = [
        Evidence(EvidenceKind.STATIC_ANALYSIS, "s1", "legacy rule 1"),
        Evidence(EvidenceKind.SOURCE_CODE, "s2", "legacy source 2"),
    ]
    assert can_corroborate(legacy_static, target_id="target-alpha", **binding)
    assert not independent_verification_items(legacy_static, target_id="target-alpha", **binding)


@pytest.mark.asyncio
async def test_ai_providers_handle_http_errors_and_redact_credentials(monkeypatch):
    import httpx

    from app.ai.anthropic_provider import AnthropicProvider
    from app.ai.openai_provider import OpenAIProvider
    from app.ai.provider import DebuggingRequest

    req = DebuggingRequest(
        project_name="fixture",
        repository_path="/tmp/fixture",
        failing_tests=[],
        static_findings=[],
        source_files=[],
        max_hypotheses=2,
    )
    seen_redirect_flags: list[bool] = []

    class _ErrorClient:
        def __init__(self, *args, **kwargs):
            seen_redirect_flags.append(bool(kwargs.get("follow_redirects", True)))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, **kwargs):
            request = httpx.Request("POST", url)
            return httpx.Response(
                401,
                request=request,
                text="Bearer sk-live-secret-token-1234567890 unauthorized",
            )

    monkeypatch.setattr(httpx, "AsyncClient", _ErrorClient)
    openai = OpenAIProvider(api_key="sk-live-secret-token-1234567890", model="gpt-4o-mini")
    anthropic = AnthropicProvider(api_key="sk-live-secret-token-1234567890", model="claude-test")

    o_resp = await openai.analyze(req)
    a_resp = await anthropic.analyze(req)
    assert not o_resp.hypotheses and o_resp.error
    assert not a_resp.hypotheses and a_resp.error
    assert "sk-live-secret-token-1234567890" not in (o_resp.error or "")
    assert "sk-live-secret-token-1234567890" not in (a_resp.error or "")
    assert seen_redirect_flags == [False, False]
