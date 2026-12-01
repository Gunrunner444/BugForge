"""Work Package E — Offline Tree-sitter grammar policy verification."""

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
from app.parsing.treesitter import (
    native_parser_status,
    parse_treesitter,
    reset_treesitter_cache,
    treesitter_available,
)
from app.plugins import reset_plugin_catalog


def test_runtime_grammar_download_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ALLOW_RUNTIME_GRAMMAR_DOWNLOAD", raising=False)
    fresh = Settings(_env_file=None)
    assert fresh.allow_runtime_grammar_download is False


def test_missing_grammars_refuse_runtime_download_and_label_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_cache_dir = tslp.cache_dir()
    original_cache_root = str(Path(original_cache_dir).parents[2])
    empty_cache = tmp_path / "empty-grammars"
    empty_cache.mkdir()

    monkeypatch.setattr(settings, "allow_runtime_grammar_download", False)
    monkeypatch.setattr(settings, "treesitter_cache_dir", str(empty_cache))
    reset_treesitter_cache()
    reset_syntax_registry()
    reset_plugin_catalog()

    try:
        # Must NEVER attempt to call get_language() (which triggers network download in 1.28.x).
        with patch(
            "tree_sitter_language_pack.get_language",
            side_effect=AssertionError("unexpected runtime grammar download"),
        ):
            for lang_id, filename, snippet in (
                ("solidity", "Vault.sol", "pragma solidity ^0.8.20; contract Vault { uint x; }\n"),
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

            # Python uses CPython AST and continues full native analysis offline.
            py_graph = parse_source("python", Path("app.py"), "def add(a, b):\n    return a + b\n")
            assert py_graph.parser_tier is ParserTier.FULL_AST
            assert py_graph.diagnostics.status == ParserStatus.NATIVE_AVAILABLE
    finally:
        # Restore original local cache so subsequent tests run normally.
        tslp.configure(PackConfig(cache_dir=original_cache_root))
        monkeypatch.setattr(settings, "treesitter_cache_dir", "")
        reset_treesitter_cache()
        reset_syntax_registry()
        reset_plugin_catalog()

    # Verify restored local grammars still parse natively with zero regression.
    if "solidity" in set(tslp.downloaded_languages()):
        sol_graph = parse_source(
            "solidity",
            Path("Vault.sol"),
            "pragma solidity ^0.8.20; contract Vault { uint256 public balance; }\n",
        )
        assert sol_graph.parser_tier is ParserTier.FULL_AST
        assert sol_graph.diagnostics.status == ParserStatus.NATIVE_AVAILABLE
