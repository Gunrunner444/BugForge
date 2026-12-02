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
