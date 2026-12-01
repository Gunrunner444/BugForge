"""Work Package C — High-value behavioral security invariant tests.

Covers defensive failure handling, invalid/incomplete evidence, provenance and
binding mismatches, corrupted rate-limit ledgers, sandbox artifact races/limits,
conservative configuration validation, and scope-guard edge cases.
"""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import update
from sqlalchemy.exc import OperationalError

from app.core.config import Settings
from app.domain.evidence import Evidence, EvidenceKind, EvidenceProvenance, EvidenceSource
from app.domain.findings import FindingStatus, SecurityFinding
from app.domain.lifecycle_policy import (
    can_corroborate,
    independent_verification_items,
    positive_reproduction,
)
from app.domain.scope import ScopeConstraint
from app.domain.trusted_evidence import (
    ServerObservation,
    is_trusted_observation,
    issue_server_observation,
    restore_server_observation,
)
from app.execution import artifacts as artifacts_mod
from app.models.http_budget import DBHttpRateWindow
from app.models.project import Project
from app.repositories.security_finding_repo import SecurityFindingRepository
from app.security_testing.errors import SafetyLimitExceededError
from app.security_testing.safety import SafetyLimits
from app.security_testing.scope_guard import ScopeGuard
from app.security_testing.scope_model import (
    ProgramScope,
    ScopeMode,
    ScopeRule,
    TestingRestriction,
)
from app.security_testing.shared_rate import reserve_http_request
from app.security_testing.target import AssetType
from app.services.finding_lifecycle import (
    FindingLifecycleService,
    LifecycleTransition,
    apply_lifecycle_transition,
)

# ── 1. trusted_evidence.py ────────────────────────────────────────────────────


def test_trusted_evidence_rejects_missing_binding_fields() -> None:
    base = Evidence(EvidenceKind.HTTP_RESPONSE, "http", "observed 200")
    with pytest.raises(ValueError, match="execution id"):
        issue_server_observation(base, execution_id="   ", observed_target="t1", finding_id="f1")
    with pytest.raises(ValueError, match="semantic target"):
        issue_server_observation(base, execution_id="exec-1", observed_target="", finding_id="f1")
    with pytest.raises(ValueError, match="finding"):
        issue_server_observation(base, execution_id="exec-1", observed_target="t1", finding_id="  ")
    with pytest.raises(ValueError, match="server observation id is required"):
        ServerObservation(
            kind=EvidenceKind.HTTP_RESPONSE,
            source="http",
            summary="no id",
            server_observation_id="",
            observation_signature="abc",
        )


def test_trusted_evidence_rejects_tampered_or_malformed_signatures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    obs = issue_server_observation(
        Evidence(EvidenceKind.HTTP_RESPONSE, "http", "observed 200"),
        execution_id="exec-1",
        observed_target="t1",
        finding_id="f1",
    )
    assert is_trusted_observation(obs) is True

    # Missing server_observation_id after construction bypass.
    no_id = object.__new__(ServerObservation)
    no_id.__dict__.update(obs.__dict__)
    object.__setattr__(no_id, "server_observation_id", "")
    assert is_trusted_observation(no_id) is False

    # Non-ASCII signature rejected without timing-compare crash.
    non_ascii = object.__new__(ServerObservation)
    non_ascii.__dict__.update(obs.__dict__)
    object.__setattr__(non_ascii, "observation_signature", "π" * len(obs.observation_signature))
    assert is_trusted_observation(non_ascii) is False

    # Mismatched signature of identical length rejected.
    mismatched = object.__new__(ServerObservation)
    mismatched.__dict__.update(obs.__dict__)
    flipped = ("0" if obs.observation_signature[0] != "0" else "1") + obs.observation_signature[1:]
    object.__setattr__(mismatched, "observation_signature", flipped)
    assert is_trusted_observation(mismatched) is False

    # restore_server_observation strips trust markers if post-restore verification fails.
    with patch("app.domain.trusted_evidence.is_trusted_observation", return_value=False):
        downgraded = restore_server_observation(obs)
    assert type(downgraded) is Evidence
    assert "observation_signature" not in downgraded.metadata
    assert "observed_target" not in downgraded.metadata


# ── 2. lifecycle_policy.py ────────────────────────────────────────────────────


def test_lifecycle_policy_defensive_rejections() -> None:
    # Wrong provenance on a REPRODUCTION evidence item is rejected (defense-in-depth).
    wrong_prov = Evidence(
        kind=EvidenceKind.REPRODUCTION,
        source="static",
        summary="reproduced",
        metadata={"reproduced": True, "outcome": "reproduced"},
    )
    object.__setattr__(wrong_prov, "provenance", EvidenceProvenance.STATIC_ANALYSIS)
    assert positive_reproduction(wrong_prov) is False

    # Contradictory reproduction record is rejected.
    contradicted = Evidence(
        kind=EvidenceKind.REPRODUCTION,
        source="repro",
        summary="contradicted",
        provenance=EvidenceProvenance.REPRODUCTION,
        metadata={"reproduced": True, "contradicts": True},
    )
    assert positive_reproduction(contradicted) is False

    # Non-numeric / out-of-range HTTP status metadata fails eligibility.
    bad_status = issue_server_observation(
        Evidence(
            kind=EvidenceKind.HTTP_RESPONSE,
            source="http",
            summary="non-numeric status",
            metadata={"status": "running"},
        ),
        execution_id="exec-bad-status",
        observed_target="target-1",
        finding_id="finding-1",
        finding_key="key-1",
        project_id="proj-1",
    )
    assert (
        independent_verification_items(
            [bad_status],
            target_id="target-1",
            finding_id="finding-1",
            finding_key="key-1",
            project_id="proj-1",
        )
        == ()
    )

    # Empty target_id / finding_id or mismatched finding_key fail binding.
    good_obs = issue_server_observation(
        Evidence(
            kind=EvidenceKind.HTTP_RESPONSE,
            source="http",
            summary="verified response",
            metadata={"status_code": 200},
        ),
        execution_id="exec-good",
        observed_target="target-1",
        finding_id="finding-1",
        finding_key="key-1",
        project_id="proj-1",
    )
    assert not can_corroborate([good_obs], target_id="", finding_id="finding-1")
    assert not can_corroborate(
        [good_obs],
        target_id="target-1",
        finding_id="finding-1",
        finding_key="wrong-key",
        project_id="proj-1",
    )

    # Observation sharing canonical identity with a positive reproduction is excluded.
    repro = Evidence(
        kind=EvidenceKind.REPRODUCTION,
        source="repro",
        summary="same",
        provenance=EvidenceProvenance.REPRODUCTION,
        metadata={"reproduced": True, "observed_target": "target-1"},
    )
    with patch(
        "app.domain.lifecycle_policy.observation_identity",
        return_value=("same-canonical-id",),
    ):
        assert (
            independent_verification_items(
                [repro, good_obs],
                target_id="target-1",
                finding_id="finding-1",
                finding_key="key-1",
                project_id="proj-1",
            )
            == ()
        )


# ── 3. shared_rate.py ─────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_shared_rate_rejects_invalid_limits_corrupted_ledger_and_dialect(engine) -> None:
    # Invalid rate/capacity rejected before touching DB.
    bad_rate = SafetyLimits(requests_per_second=float("nan"), max_requests=5)
    with pytest.raises(SafetyLimitExceededError, match="Invalid HTTP admission limits"):
        await reserve_http_request(engine, session_id="s1", limits=bad_rate, lab=True)

    zero_cap = SafetyLimits(requests_per_second=1.0, max_requests=0)
    with pytest.raises(SafetyLimitExceededError, match="Invalid HTTP admission limits"):
        await reserve_http_request(engine, session_id="s1", limits=zero_cap, lab=True)

    # Corrupted ledger (future / unsorted timestamps) fails closed.
    from sqlalchemy import delete, insert

    async with engine.begin() as conn:
        await conn.execute(delete(DBHttpRateWindow))
        await conn.execute(
            insert(DBHttpRateWindow).values(
                id=1, recent_us=[9_999_999_999_999_999], blocked_until_us=0
            )
        )
    with pytest.raises(SafetyLimitExceededError, match="Invalid HTTP admission ledger"):
        await reserve_http_request(
            engine, session_id="s-corrupt", limits=SafetyLimits.lab(), lab=True
        )

    # Restore clean ledger for subsequent tests.
    async with engine.begin() as conn:
        await conn.execute(
            update(DBHttpRateWindow)
            .where(DBHttpRateWindow.id == 1)
            .values(recent_us=[], blocked_until_us=0)
        )

    # Unsupported dialect fails closed.
    fake_conn = MagicMock()
    fake_conn.dialect.name = "mysql"
    fake_row = SimpleNamespace(recent_us=[], blocked_until_us=0)
    fake_conn.execute = AsyncMock(
        side_effect=[
            MagicMock(),
            MagicMock(one=MagicMock(return_value=fake_row)),
        ]
    )
    fake_cm = MagicMock()
    fake_cm.__aenter__ = AsyncMock(return_value=fake_conn)
    fake_cm.__aexit__ = AsyncMock(return_value=False)
    fake_engine = MagicMock()
    fake_engine.begin.return_value = fake_cm

    with pytest.raises(SafetyLimitExceededError, match="Unsupported HTTP admission database"):
        await reserve_http_request(
            fake_engine, session_id="s-mysql", limits=SafetyLimits.lab(), lab=True
        )


# ── 4. artifacts.py ───────────────────────────────────────────────────────────


def test_artifacts_enforces_entry_limit_unreadable_files_and_races(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Too many entries rejected cleanly.
    for idx in range(5):
        (tmp_path / f"f{idx}.txt").write_text("ok", encoding="utf-8")
    monkeypatch.setattr(artifacts_mod, "_MAX_ENTRIES", 3)
    with pytest.raises(artifacts_mod.ArtifactLimitExceededError, match="Too many entries"):
        artifacts_mod.collect_output_artifacts(str(tmp_path))

    # Restore entry cap; test unreadable file skipped safely via OSError handler.
    monkeypatch.setattr(artifacts_mod, "_MAX_ENTRIES", 1024)
    unreadable_dir = tmp_path / "unreadable_case"
    unreadable_dir.mkdir()
    good = unreadable_dir / "good.txt"
    good.write_text("hello", encoding="utf-8")
    secret = unreadable_dir / "secret.txt"
    secret.write_text("blocked", encoding="utf-8")
    secret.chmod(0o000)
    try:
        collected = artifacts_mod.collect_output_artifacts(str(unreadable_dir))
    finally:
        secret.chmod(0o600)
    assert collected == {"good.txt": "hello"}

    # Simulated TOCTOU hardlink race (opened.st_nlink != 1) is skipped safely.
    race_dir = tmp_path / "race_case"
    race_dir.mkdir()
    target = race_dir / "data.txt"
    target.write_text("payload", encoding="utf-8")
    real_fstat = os.fstat

    def fake_fstat_hardlink(fd: int):
        st = real_fstat(fd)
        return SimpleNamespace(st_mode=st.st_mode, st_nlink=2, st_size=st.st_size)

    monkeypatch.setattr(artifacts_mod.os, "fstat", fake_fstat_hardlink)
    assert artifacts_mod.collect_output_artifacts(str(race_dir)) == {}

    # Growing file exceeding limit between fstat (size=0) and stream.read raises.
    def fake_fstat_zero_size(fd: int):
        st = real_fstat(fd)
        return SimpleNamespace(st_mode=st.st_mode, st_nlink=1, st_size=0)

    monkeypatch.setattr(artifacts_mod.os, "fstat", fake_fstat_zero_size)
    monkeypatch.setattr(artifacts_mod, "_MAX_FILE_BYTES", 3)
    with pytest.raises(artifacts_mod.ArtifactLimitExceededError, match="artifact budget"):
        artifacts_mod.collect_output_artifacts(str(race_dir))


# ── 5. finding_lifecycle.py ───────────────────────────────────────────────────


class _MixedCollector:
    def collect(self, source: EvidenceSource) -> list[Evidence]:
        return [
            Evidence(EvidenceKind.HTTP_RESPONSE, "http", "valid observation"),
            Evidence(EvidenceKind.AI_ANALYSIS, "ai", "dropped by attribution"),
        ]


@pytest.mark.asyncio
async def test_finding_lifecycle_defensive_branches(db_session, tmp_path: Path) -> None:
    project = Project(name=f"wp-c-{uuid4().hex[:6]}", repository_path=str(tmp_path))
    db_session.add(project)
    await db_session.flush()

    repo = SecurityFindingRepository(db_session)
    service = FindingLifecycleService(repo)

    # Finding with no source_location exercises _peers returning () safely.
    finding_no_loc = SecurityFinding(
        title="No location finding",
        status=FindingStatus.POTENTIAL,
        description="Synthetic finding without source location",
        vulnerability_class="eval-exec",
        source_location=None,
    )
    rows = await service.persist_static_scan(
        [finding_no_loc], project_id=project.id, analysis_id=None
    )
    fid = rows[0].id

    # Exercise project_id normalization on record_collected_evidence + None stamp skip.
    with patch(
        "app.services.finding_lifecycle.stamp_server_attribution",
        side_effect=[None, Evidence(EvidenceKind.HTTP_RESPONSE, "http", "valid observation")],
    ):
        updated = await service.record_collected_evidence(
            fid,
            EvidenceSource(),
            [_MixedCollector()],
            project_id=project.id,
            transition=LifecycleTransition.NONE,
        )
    assert updated.project_id == str(project.id)

    # Exercise REJECT and NONE transitions cleanly via domain policy.
    rejected = apply_lifecycle_transition(updated, LifecycleTransition.REJECT)
    assert rejected.status is FindingStatus.REJECTED
    unchanged = apply_lifecycle_transition(updated, LifecycleTransition.NONE)
    assert unchanged.status == updated.status

    # Database error propagation does not silently swallow failures.
    broken_repo = MagicMock(spec=SecurityFindingRepository)
    broken_repo.get_for_update = AsyncMock(
        side_effect=OperationalError("SELECT 1", {}, Exception("db down"))
    )
    broken_service = FindingLifecycleService(broken_repo)
    with pytest.raises(OperationalError):
        await broken_service.attach_evidence(fid, [])


# ── 6. config.py ──────────────────────────────────────────────────────────────


def test_config_validation_defensive_branches() -> None:
    # Invalid log level rejected.
    with pytest.raises(ValidationError, match="log_level"):
        Settings(_env_file=None, log_level="VERBOSE")

    # Invalid discovery mode rejected.
    with pytest.raises(ValidationError, match="discovery_mode"):
        Settings(_env_file=None, discovery_mode="always")

    # Production mode accepts valid random secret + strong PG password + empty bounty DB URL.
    strong_secret = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8"
    prod = Settings(
        _env_file=None,
        environment="production",
        secret_key=strong_secret,
        postgres_password="strong-unique-db-pass-98765",
        database_url="postgresql+asyncpg://bugforge:strong-unique-db-pass-98765@db:5432/bugforge",
        bounty_campaign_database_url="",
    )
    assert prod.secret_key == strong_secret
    assert prod.bounty_campaign_database_url == ""

    # Production mode rejects example POSTGRES_PASSWORD and malformed DATABASE_URL.
    with pytest.raises(ValidationError, match="POSTGRES_PASSWORD"):
        Settings(
            _env_file=None,
            environment="production",
            secret_key=strong_secret,
            postgres_password="bugforge_dev",
            database_url="postgresql+asyncpg://bugforge:strong-unique-db-pass-98765@db:5432/bugforge",
        )
    with pytest.raises(ValidationError, match="valid DATABASE_URL"):
        Settings(
            _env_file=None,
            environment="production",
            secret_key=strong_secret,
            database_url="not-a-valid-sqlalchemy-url",
        )


# ── 7. scope_guard.py ─────────────────────────────────────────────────────────


def test_scope_guard_defensive_edge_cases() -> None:
    # from_constraint helper builds an enforcing ScopeGuard.
    guard = ScopeGuard.from_constraint(
        ScopeConstraint(
            allowed_hosts=("api.example.test",),
            excluded_hosts=("admin.example.test",),
            allowed_methods=("GET",),
            allow_active_testing=True,
            program_name="constraint-test",
        )
    )
    assert guard.is_allowed("https://api.example.test/v1") is True
    assert guard.is_allowed("https://admin.example.test/v1") is False

    # Unnormalizable / malformed target fails closed.
    malformed = guard.authorize("http://[::1")
    assert malformed.allowed is False
    assert "UNKNOWN TARGET = DENY" in malformed.reason

    # Lab mode with explicit includes denies other loopback hosts and disallowed methods.
    lab_scope = ProgramScope(
        program_name="lab",
        lab_mode=True,
        allow_active_testing=True,
        allowed_methods=("GET",),
        includes=(ScopeRule(identifier="127.0.0.1", allow_active_testing=True),),
    )
    lab_guard = ScopeGuard(lab_scope)
    assert lab_guard.authorize("http://localhost/health", method="GET").allowed is False
    assert lab_guard.authorize("http://127.0.0.1/health", method="DELETE").allowed is False
    assert lab_guard.authorize("http://127.0.0.1/health", method="GET").allowed is True

    # Open scope still denies unknown assets automatically.
    open_scope = ProgramScope(
        program_name="open",
        scope_mode=ScopeMode.OPEN,
        allow_active_testing=True,
        includes=(ScopeRule(identifier="known.example.test", allow_active_testing=True),),
    )
    open_guard = ScopeGuard(open_scope)
    open_decision = open_guard.authorize("https://unknown.example.test/")
    assert open_decision.allowed is False
    assert "Open-scope program" in open_decision.reason

    # Asset type and automated-scanning restrictions are enforced.
    restricted_scope = ProgramScope(
        program_name="restricted",
        allow_active_testing=True,
        includes=(
            ScopeRule(identifier="skip-me.example.test", is_exclusion=True),
            ScopeRule(
                identifier="unsupported.example.test",
                asset_type=AssetType.UNSUPPORTED,
                allow_active_testing=True,
            ),
            ScopeRule(
                identifier="repo.example.test",
                asset_type=AssetType.SOURCE_CODE,
                allow_active_testing=True,
            ),
            ScopeRule(
                identifier="manual.example.test",
                asset_type=AssetType.DOMAIN,
                allow_active_testing=True,
                restriction=TestingRestriction.NO_AUTOMATED_SCANNING,
                path_prefix="/app",
                exclusions=(
                    "   ",
                    "bad[host",
                    "10.0.0.0/8",
                    "192.0.2.5",
                    "https://other.example.test/x",
                    "https://manual.example.test/app/secret",
                ),
            ),
            ScopeRule(
                identifier="https://[::1",
                asset_type=AssetType.URL,
                allow_active_testing=True,
            ),
        ),
    )
    rguard = ScopeGuard(restricted_scope)
    assert rguard.authorize("https://skip-me.example.test/").allowed is False
    assert "UNSUPPORTED ASSET TYPE" in rguard.authorize("https://unsupported.example.test/").reason
    assert "cannot be actively tested" in rguard.authorize("https://repo.example.test/").reason
    assert rguard.authorize("https://manual.example.test/other", tool="manual").allowed is False
    assert (
        "Automated scanning is restricted"
        in rguard.authorize("https://manual.example.test/app/home", tool="nuclei").reason
    )
    assert rguard.authorize("https://manual.example.test/app/home", tool="manual").allowed is True
    assert (
        rguard.authorize("https://manual.example.test/app/secret", tool="manual").allowed is False
    )
    # Directly verify fallback return False in _exclusion_token_matches when normalized target has no hostname.
    norm = rguard.normalizer.normalize("https://manual.example.test/app/home")
    with patch.object(
        rguard.normalizer,
        "normalize",
        return_value=SimpleNamespace(cidr=None, ip=None, scheme="https", hostname="", path="/"),
    ):
        assert rguard._exclusion_token_matches("example-token", norm) is False
