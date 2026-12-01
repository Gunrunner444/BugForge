"""Release controls exercised with local metadata and synthetic operator tokens."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi import HTTPException

from app.core.config import _VALID_AI_PROVIDERS, Settings
from app.plugins import get_plugin_catalog
from app.security_testing.errors import RestrictedActivityError
from app.security_testing.operator_auth import (
    OperatorAuthenticator,
    OperatorSession,
    optional_operator,
)


def test_documented_providers_match_config_and_registry():
    root = Path(__file__).resolve().parents[2]
    example = (root / ".env.example").read_text().splitlines()
    line = next(line for line in example if line.startswith("# Supported providers: "))
    documented = set(line.removeprefix("# Supported providers: ").split(" | "))
    assert documented == _VALID_AI_PROVIDERS
    registry = get_plugin_catalog().ai_providers
    assert set(registry.available_ids()) <= documented
    assert all(registry.has(provider) for provider in documented)
    assert Settings(_env_file=root / ".env.example").ai_provider == "mock"


@pytest.mark.parametrize(
    ("token", "presented", "identity", "status"),
    [
        ("", "x", "reviewer", 401),
        ("token", "", "reviewer", 401),
        ("token", "wrong", "reviewer", 401),
        ("token", "token", "ai", 403),
    ],
)
def test_operator_denials(token, presented, identity, status):
    auth = OperatorAuthenticator(token, identity)
    assert auth.configured == bool(token)
    with pytest.raises(HTTPException) as denied:
        auth.authenticate(presented)
    assert denied.value.status_code == status


@pytest.mark.parametrize(("identity", "source"), [("", "local_session"), ("reviewer", "client")])
def test_untrusted_operator_records_are_rejected(identity, source):
    session = OperatorSession(identity, datetime.now(UTC), source=source)
    with pytest.raises(RestrictedActivityError):
        session.assert_human()


def test_optional_operator_proof(monkeypatch):
    monkeypatch.setenv("BUGFORGE_OPERATOR_TOKEN", "offline-token")
    monkeypatch.setenv("BUGFORGE_OPERATOR_IDENTITY", "test-reviewer")
    assert optional_operator(None) is None
    assert optional_operator("offline-token").identity == "test-reviewer"


def test_corroboration_rejects_foreign_target_among_source_records():
    from app.domain.evidence import Evidence, EvidenceKind
    from app.domain.lifecycle_policy import can_corroborate

    records = [
        Evidence(EvidenceKind.SOURCE_CODE, "src", label, metadata={"observed_target": target})
        for label, target in [("first location", "A"), ("unrelated location", "B")]
    ]
    assert not can_corroborate(records, target_id="A")


def test_dependency_locks_cover_active_project_requirements():
    import tomllib

    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name

    backend = Path(__file__).resolve().parents[1]
    project = tomllib.loads((backend / "pyproject.toml").read_text())["project"]

    def read_lock(name):
        result = {}
        for entry in (backend / name).read_text().replace("\\\n", " ").splitlines():
            entry = entry.strip()
            if not entry or entry.startswith("#"):
                continue
            requirement, hashes = entry.split("--hash=", 1)
            assert hashes.startswith("sha256:")
            req = Requirement(requirement.strip())
            if req.marker and not req.marker.evaluate():
                continue
            [pin] = req.specifier
            assert pin.operator == "==" and "*" not in pin.version
            result[canonicalize_name(req.name)] = pin.version
        return result

    runtime = read_lock("requirements-runtime.lock")
    dev = read_lock("requirements-dev.lock")
    assert runtime.items() <= dev.items()
    for deps, lock in [
        (project["dependencies"], runtime),
        (project["optional-dependencies"]["dev"], dev),
    ]:
        for spec in deps:
            dep = Requirement(spec)
            if not dep.marker or dep.marker.evaluate():
                assert lock[canonicalize_name(dep.name)] in dep.specifier


def test_ci_workflows_and_compose_parse_as_valid_yaml():
    import yaml

    root = Path(__file__).resolve().parents[2]
    workflows = sorted((root / ".github" / "workflows").glob("*.yml"))
    assert workflows
    for path in workflows:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert isinstance(doc, dict) and "jobs" in doc
    backend_ci = yaml.safe_load((root / ".github" / "workflows" / "backend.yml").read_text("utf-8"))
    assert "runtime-fixture" in backend_ci["jobs"]
    rt_steps = backend_ci["jobs"]["runtime-fixture"]["steps"]
    assert any(
        (step.get("env") or {}).get("BUGFORGE_REQUIRE_RUNTIME_FIXTURE") == "1" for step in rt_steps
    )
    compose = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))
    assert isinstance(compose, dict) and "services" in compose


def test_alembic_current_head_is_exact_release_revision():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    backend = Path(__file__).resolve().parents[1]
    script = ScriptDirectory.from_config(Config(str(backend / "alembic.ini")))
    assert script.get_current_head() == "029"
