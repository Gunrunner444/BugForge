"""Work Package B (R11-02) / WP-E — Offline Tree-sitter grammar policy verification."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
import tree_sitter_language_pack as tslp
from tree_sitter_language_pack.options import PackConfig

from app.core.config import Settings, settings
from app.domain.language import ParserTier
from app.parsing.engine import parse_source, reset_syntax_registry
from app.parsing.model import ParserStatus
from app.parsing.solidity_graph import parse_solidity_source
from app.parsing.treesitter import (
    native_parser_status,
    parse_treesitter,
    reset_treesitter_cache,
    treesitter_available,
)
from app.plugins import reset_plugin_catalog

SYNTHETIC_SOL = "pragma solidity ^0.8.20;\ncontract Vault {\n    uint256 public balance;\n}\n"


def _reset_all_parser_caches() -> None:
    reset_treesitter_cache()
    reset_syntax_registry()
    reset_plugin_catalog()


def test_runtime_grammar_download_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ALLOW_RUNTIME_GRAMMAR_DOWNLOAD", raising=False)
    fresh = Settings(_env_file=None)
    assert fresh.allow_runtime_grammar_download is False


def test_r11_02_solidity_specialized_entry_point_respects_empty_and_missing_inventory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R11-02 regression: parse_solidity_source and parse_source never call get_language offline."""
    monkeypatch.setattr(settings, "allow_runtime_grammar_download", False)

    # Case 1: Empty mocked inventory — loader spy MUST NOT be invoked.
    _reset_all_parser_caches()
    calls: list[str] = []

    def spy_get_language(name: str) -> object:
        calls.append(name)
        raise AssertionError(f"unexpected get_language({name!r}) call")

    try:
        with (
            patch("tree_sitter_language_pack.downloaded_languages", return_value=[]),
            patch("tree_sitter_language_pack.get_language", side_effect=spy_get_language),
        ):
            direct = parse_solidity_source(Path("Vault.sol"), SYNTHETIC_SOL)
            assert direct.parser_tier is ParserTier.PROFILE_FALLBACK
            assert direct.diagnostics.status == ParserStatus.PROFILE_FALLBACK
            assert direct.diagnostics.native_available is False
            assert "runtime download disabled" in (direct.diagnostics.fallback_reason or "")

            via_engine = parse_source("solidity", Path("Vault.sol"), SYNTHETIC_SOL)
            assert via_engine.parser_tier is ParserTier.PROFILE_FALLBACK
            assert via_engine.diagnostics.status == ParserStatus.PROFILE_FALLBACK
            assert via_engine.diagnostics.native_available is False
            assert calls == []

        # Case 2: Missing inventory interface (downloaded_languages is None/absent) — fail closed.
        _reset_all_parser_caches()
        with (
            patch("tree_sitter_language_pack.downloaded_languages", None),
            patch("tree_sitter_language_pack.get_language", side_effect=spy_get_language),
        ):
            missing_inv = parse_solidity_source(Path("Vault.sol"), SYNTHETIC_SOL)
            assert missing_inv.parser_tier is ParserTier.PROFILE_FALLBACK
            assert missing_inv.diagnostics.status == ParserStatus.PROFILE_FALLBACK
            assert missing_inv.diagnostics.native_available is False
            assert "inventory unavailable" in (missing_inv.diagnostics.fallback_reason or "")
            assert native_parser_status("solidity").available is False
            assert calls == []

        # Case 3: Inventory interface raises OSError — fail closed without calling loader.
        _reset_all_parser_caches()
        with (
            patch(
                "tree_sitter_language_pack.downloaded_languages",
                side_effect=OSError("cache unreadable"),
            ),
            patch("tree_sitter_language_pack.get_language", side_effect=spy_get_language),
        ):
            broken_inv = parse_solidity_source(Path("Vault.sol"), SYNTHETIC_SOL)
            assert broken_inv.parser_tier is ParserTier.PROFILE_FALLBACK
            assert broken_inv.diagnostics.status == ParserStatus.PROFILE_FALLBACK
            assert calls == []

        # Case 4: Populated inventory returning invalid grammar object degrades cleanly to fallback.
        _reset_all_parser_caches()
        with (
            patch("tree_sitter_language_pack.downloaded_languages", return_value=["solidity"]),
            patch("tree_sitter_language_pack.get_language", return_value="not-a-valid-grammar"),
        ):
            invalid_grammar = parse_solidity_source(Path("Vault.sol"), SYNTHETIC_SOL)
            assert invalid_grammar.parser_tier is ParserTier.PROFILE_FALLBACK
            assert invalid_grammar.diagnostics.status == ParserStatus.PROFILE_FALLBACK
            assert invalid_grammar.diagnostics.native_available is False
    finally:
        _reset_all_parser_caches()


def test_missing_grammars_refuse_runtime_download_and_label_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_cache_dir = tslp.cache_dir()
    original_cache_root = str(Path(original_cache_dir).parents[2])
    empty_cache = tmp_path / "empty-grammars"
    empty_cache.mkdir()

    monkeypatch.setattr(settings, "allow_runtime_grammar_download", False)
    monkeypatch.setattr(settings, "treesitter_cache_dir", str(empty_cache))
    _reset_all_parser_caches()

    try:
        # Must NEVER attempt to call get_language() (which triggers network download in 1.28.x).
        with patch(
            "tree_sitter_language_pack.get_language",
            side_effect=AssertionError("unexpected runtime grammar download"),
        ):
            for lang_id, filename, snippet in (
                ("solidity", "Vault.sol", SYNTHETIC_SOL),
                ("javascript", "app.js", "function run(a) { return a + 1; }\n"),
            ):
                status = native_parser_status(lang_id)
                assert status.available is False
                assert "runtime download disabled" in status.reason
                assert treesitter_available(lang_id) is False
                assert parse_treesitter(lang_id, snippet) is None

                graph = parse_source(lang_id, Path(filename), snippet)
                assert graph.parser_tier is ParserTier.PROFILE_FALLBACK
                assert graph.diagnostics.status == ParserStatus.PROFILE_FALLBACK
                assert graph.diagnostics.native_available is False

            # Direct specialized Solidity entry point also stays strictly offline.
            direct_sol = parse_solidity_source(Path("Vault.sol"), SYNTHETIC_SOL)
            assert direct_sol.parser_tier is ParserTier.PROFILE_FALLBACK
            assert direct_sol.diagnostics.status == ParserStatus.PROFILE_FALLBACK

            # Python uses CPython AST and continues full native analysis offline.
            py_graph = parse_source("python", Path("app.py"), "def add(a, b):\n    return a + b\n")
            assert py_graph.parser_tier is ParserTier.FULL_AST
            assert py_graph.diagnostics.status == ParserStatus.NATIVE_AVAILABLE
    finally:
        # Restore original local cache so subsequent tests run normally.
        tslp.configure(PackConfig(cache_dir=original_cache_root))
        monkeypatch.setattr(settings, "treesitter_cache_dir", "")
        _reset_all_parser_caches()

    # Verify populated local cache parses Solidity natively through both entry points.
    if "solidity" in set(tslp.downloaded_languages()):
        sol_direct = parse_solidity_source(Path("Vault.sol"), SYNTHETIC_SOL)
        assert sol_direct.parser_tier is ParserTier.FULL_AST
        assert sol_direct.diagnostics.status == ParserStatus.NATIVE_AVAILABLE
        assert sol_direct.parser_backend == "tree_sitter"

        sol_graph = parse_source("solidity", Path("Vault.sol"), SYNTHETIC_SOL)
        assert sol_graph.parser_tier is ParserTier.FULL_AST
        assert sol_graph.diagnostics.status == ParserStatus.NATIVE_AVAILABLE
