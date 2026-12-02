"""Regression tests for diagnostic secret redaction (Release 2C / D02)."""

from __future__ import annotations

import json

from app.discovery.capabilities import ResultStatus
from app.discovery.results import DynamicResult
from app.security_testing.secrets import detect_secrets, redact_text


def test_redact_text_and_detect_secrets_cover_synthetic_sk_keys() -> None:
    fake_sk = "sk-" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    fake_proj = "sk-proj-" + "AbCdEf1234567890GhIjKlMnOpQrStUv"
    fake_ant = "sk-ant-api03-" + "AbCdEf1234567890GhIjKlMnOpQr"
    fake_stripe = "sk_live_" + "1234567890AbCdEfGhIjKlMnOpQr"

    for fake in (fake_sk, fake_proj, fake_ant, fake_stripe):
        redacted = redact_text(f"err key={fake} end")
        assert fake not in redacted
        assert "[REDACTED]" in redacted
        hits = detect_secrets(f"payload {fake}")
        assert hits, f"expected detect_secrets to flag synthetic marker {fake[:10]}..."


def test_redact_text_preserves_ordinary_diagnostic_identifiers() -> None:
    ordinary_samples = (
        "task-01234567890123456789012345 completed in 12ms",
        "disk-abcdefghijklmnopqrstuvwxyz012345 usage normal",
        "risk-assessment-check-0123456789012345 passed",
        "Contract Vault.withdraw(uint256) reverted with sk-short",
        "max_file_size_bytes=1048576 files=40",
    )
    for sample in ordinary_samples:
        assert redact_text(sample) == sample
        assert detect_secrets(sample) == ()


def test_dynamic_result_and_evidence_redact_d02_synthetic_credentials() -> None:
    fake_pat = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    fake_sk = "sk-" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    digest = "a" * 64

    res = DynamicResult(
        engine="bugforge-static",
        language="solidity",
        target="Secrets",
        status=ResultStatus.FAILED,
        executed=False,
        stdout=f"token={fake_pat}",
        stderr=f"key={fake_sk}",
        oracle_explanation=f"failed with {fake_pat} and {fake_sk}",
        metadata={
            "limitations": f"err {fake_sk} and {fake_pat}",
            "program_context": digest,
        },
    )
    ev = res.to_evidence()
    blob = " ".join(
        [
            res.stdout,
            res.stderr,
            res.oracle_explanation,
            res.metadata.get("limitations", ""),
            ev.summary,
            ev.details,
            json.dumps(ev.metadata),
        ]
    )
    assert fake_pat not in blob
    assert fake_sk not in blob
    # Non-limitation metadata identifiers such as program_context digests remain intact.
    assert res.metadata["program_context"] == digest
    assert ev.metadata["program_context"] == digest

    # Post-init mutation of diagnostic fields still cannot leak through to_evidence().
    res.oracle_explanation = f"post-init {fake_sk}"
    res.metadata["limitations"] = f"post-init {fake_pat}"
    ev2 = res.to_evidence()
    blob2 = " ".join([ev2.summary, json.dumps(ev2.metadata)])
    assert fake_sk not in blob2
    assert fake_pat not in blob2


def test_to_evidence_prevents_coverage_and_metadata_collisions_on_protected_fields() -> None:
    fake_sk = "sk-" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    fake_pat = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    program_digest = "a" * 64
    coverage_digest = "b" * 64

    # 1. Caller metadata supplying oracle cannot overwrite authoritative oracle_explanation.
    r_oracle_meta = DynamicResult(
        engine="bugforge-static",
        language="solidity",
        target="Vault",
        status=ResultStatus.FAILED,
        oracle_explanation="counterexample reaches withdraw",
        metadata={"oracle": f"meta {fake_sk}", "program_context": program_digest},
    )
    ev_oracle_meta = r_oracle_meta.to_evidence()
    assert ev_oracle_meta.metadata["oracle"] == "counterexample reaches withdraw"
    assert fake_sk not in json.dumps(ev_oracle_meta.metadata)
    assert fake_sk not in r_oracle_meta.metadata["oracle"]
    assert ev_oracle_meta.metadata["program_context"] == program_digest

    # 2. Caller metadata supplying crash cannot overwrite authoritative crash field.
    r_crash_meta = DynamicResult(
        engine="bugforge-static",
        language="solidity",
        target="Vault",
        status=ResultStatus.FAILED,
        crash="AssertionError at Vault.sol:42",
        metadata={"crash": f"meta {fake_sk}", "program_context": program_digest},
    )
    ev_crash_meta = r_crash_meta.to_evidence()
    assert ev_crash_meta.metadata["crash"] == "AssertionError at Vault.sol:42"
    assert fake_sk not in json.dumps(ev_crash_meta.metadata)
    assert fake_sk not in r_crash_meta.metadata["crash"]
    assert ev_crash_meta.metadata["program_context"] == program_digest

    # 3. Coverage supplying limitations when metadata omits it is redacted post-merge.
    r_lim_cov = DynamicResult(
        engine="bugforge-static",
        language="solidity",
        target="Vault",
        status=ResultStatus.FAILED,
        coverage={"limitations": f"cov {fake_sk}", "branch_digest": coverage_digest},
        metadata={"program_context": program_digest},
    )
    ev_lim_cov = r_lim_cov.to_evidence()
    assert fake_sk not in json.dumps(ev_lim_cov.metadata)
    assert "[REDACTED]" in ev_lim_cov.metadata["limitations"]
    assert ev_lim_cov.metadata["branch_digest"] == coverage_digest
    assert ev_lim_cov.metadata["program_context"] == program_digest

    # 4. Both coverage and metadata supplying oracle, crash, and limitations (including post-init mutation).
    r_both = DynamicResult(
        engine="bugforge-static",
        language="solidity",
        target="Vault",
        status=ResultStatus.FAILED,
        oracle_explanation="legitimate oracle detail",
        crash="legitimate crash detail",
        coverage={
            "oracle": f"cov {fake_sk}",
            "crash": f"cov {fake_pat}",
            "limitations": f"cov {fake_sk}",
            "lines_covered": "42",
        },
        metadata={
            "oracle": f"meta {fake_pat}",
            "crash": f"meta {fake_sk}",
            "limitations": f"meta {fake_pat}",
            "program_context": program_digest,
        },
    )
    ev_both = r_both.to_evidence()
    assert ev_both.metadata["oracle"] == "legitimate oracle detail"
    assert ev_both.metadata["crash"] == "legitimate crash detail"
    assert ev_both.metadata["limitations"] == "meta [REDACTED]"
    assert ev_both.metadata["lines_covered"] == "42"
    assert ev_both.metadata["program_context"] == program_digest
    assert fake_sk not in json.dumps(ev_both.metadata)
    assert fake_pat not in json.dumps(ev_both.metadata)

    # Post-init direct mutation on both mappings still cannot leak through to_evidence().
    r_both.coverage["limitations"] = f"mut-cov {fake_sk}"
    r_both.metadata.pop("limitations", None)
    r_both.coverage["oracle"] = f"mut-cov {fake_sk}"
    r_both.metadata["oracle"] = f"mut-meta {fake_pat}"
    r_both.coverage["crash"] = f"mut-cov {fake_pat}"
    r_both.metadata["crash"] = f"mut-meta {fake_sk}"
    ev_mut = r_both.to_evidence()
    assert ev_mut.metadata["oracle"] == "legitimate oracle detail"
    assert ev_mut.metadata["crash"] == "legitimate crash detail"
    assert ev_mut.metadata["limitations"] == "mut-cov [REDACTED]"
    assert fake_sk not in json.dumps(ev_mut.metadata)
    assert fake_pat not in json.dumps(ev_mut.metadata)
