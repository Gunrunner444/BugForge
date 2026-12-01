"""Tree-sitter parser cache.

Grammars are loaded once per process from the pinned language pack. A Parser
instance is created per parse because tree-sitter parsers are not thread-safe.
Source size is bounded. Analysis never downloads grammars from the network.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass

from app.core.config import settings
from app.parsing.span import SourceSpan, span_from_ts_node

logger = logging.getLogger(__name__)

_LOCK = threading.Lock()
_LANGUAGES: dict[str, object] = {}
_UNAVAILABLE: set[str] = set()
_UNAVAILABLE_REASONS: dict[str, str] = {}
_CONFIGURED_CACHE_DIR: str | None = None

# Tested pair (see tests/test_semantic/test_phase11_dataflow.py and
# tests/test_semantic/test_offline_grammar_policy.py):
#   tree-sitter==0.26.0
#   tree-sitter-language-pack==1.28.0
# Because tree-sitter-language-pack 1.28.x downloads compiled shared libraries
# on demand when a grammar is absent from the local cache, BugForge checks
# ``downloaded_languages()`` first and refuses runtime network downloads unless
# ``ALLOW_RUNTIME_GRAMMAR_DOWNLOAD=true`` is explicitly configured.
TS_LANGUAGE_IDS: dict[str, str] = {
    "python": "python",
    "javascript": "javascript",
    "typescript": "typescript",
    "tsx": "tsx",
    "ruby": "ruby",
    "c": "c",
    "cpp": "cpp",
    "go": "go",
    "rust": "rust",
    "java": "java",
    "php": "php",
    "kotlin": "kotlin",
    "swift": "swift",
    "csharp": "csharp",
    "shell": "bash",
    "html": "html",
    "css": "css",
    "scss": "scss",
    "sql": "sql",
    "solidity": "solidity",
}

# Grammars exist in the pack but BugForge does not yet meet the full-analysis
# contract for these languages (quality catalog, taint vocab, fixtures).
DETECTION_ONLY_TS_IDS: dict[str, str] = {
    "r": "r",
    "scala": "scala",
    "dart": "dart",
    "lua": "lua",
    "elixir": "elixir",
}

MAX_PARSE_BYTES = 2 * 1024 * 1024
MAX_WALK_NODES = 40_000
MAX_NESTING = 256

TESTED_TREE_SITTER = "0.26.0"
TESTED_LANGUAGE_PACK = "1.28.0"


@dataclass(frozen=True)
class TreeSitterTree:
    language_id: str
    ts_language: str
    source_bytes: bytes
    tree: object
    truncated: bool = False


@dataclass(frozen=True)
class NativeParserStatus:
    language_id: str
    available: bool
    ts_language: str | None
    reason: str = ""


def treesitter_available(language_id: str) -> bool:
    ts_id = TS_LANGUAGE_IDS.get(language_id)
    if ts_id is None:
        return False
    return _language(ts_id) is not None


def native_parser_status(language_id: str) -> NativeParserStatus:
    ts_id = TS_LANGUAGE_IDS.get(language_id)
    if ts_id is None:
        return NativeParserStatus(
            language_id=language_id,
            available=False,
            ts_language=None,
            reason="no bundled grammar mapping",
        )
    if _language(ts_id) is None:
        return NativeParserStatus(
            language_id=language_id,
            available=False,
            ts_language=ts_id,
            reason=_UNAVAILABLE_REASONS.get(ts_id, "native parser unavailable"),
        )
    return NativeParserStatus(
        language_id=language_id,
        available=True,
        ts_language=ts_id,
        reason="native parser available",
    )


def reset_treesitter_cache() -> None:
    """Test helper. Does not download grammars."""
    global _CONFIGURED_CACHE_DIR
    with _LOCK:
        _LANGUAGES.clear()
        _UNAVAILABLE.clear()
        _UNAVAILABLE_REASONS.clear()
        _CONFIGURED_CACHE_DIR = None


def load_treesitter_language(ts_id: str) -> object | None:
    """Load a tree-sitter grammar strictly through the offline acquisition policy."""
    return _language(ts_id)


def _language(ts_id: str) -> object | None:
    global _CONFIGURED_CACHE_DIR
    with _LOCK:
        if ts_id in _UNAVAILABLE:
            return None
        cached = _LANGUAGES.get(ts_id)
        if cached is not None:
            return cached
        try:
            import tree_sitter_language_pack as tslp

            configured_dir = settings.treesitter_cache_dir.strip()
            if configured_dir and configured_dir != _CONFIGURED_CACHE_DIR:
                configure_fn = getattr(tslp, "configure", None)
                pack_config_cls = getattr(tslp, "PackConfig", None)
                if callable(configure_fn) and pack_config_cls is not None:
                    configure_fn(pack_config_cls(cache_dir=configured_dir))
                    _CONFIGURED_CACHE_DIR = configured_dir

            if not settings.allow_runtime_grammar_download:
                downloaded_fn = getattr(tslp, "downloaded_languages", None)
                if not callable(downloaded_fn):
                    reason = "local grammar inventory unavailable (runtime download disabled)"
                    logger.warning(
                        "Tree-sitter grammar %s unavailable: %s",
                        ts_id,
                        reason,
                    )
                    _UNAVAILABLE.add(ts_id)
                    _UNAVAILABLE_REASONS[ts_id] = reason
                    return None
                local_grammars = set(downloaded_fn())
                if ts_id not in local_grammars:
                    reason = "grammar not installed locally (runtime download disabled)"
                    logger.warning(
                        "Tree-sitter grammar %s unavailable: %s",
                        ts_id,
                        reason,
                    )
                    _UNAVAILABLE.add(ts_id)
                    _UNAVAILABLE_REASONS[ts_id] = reason
                    return None

            lang = tslp.get_language(ts_id)
            if lang is None:
                raise ValueError(f"grammar loader returned None for {ts_id}")
        except Exception as exc:  # pragma: no cover - environment-specific
            logger.warning("Tree-sitter grammar %s unavailable: %s", ts_id, exc)
            _UNAVAILABLE.add(ts_id)
            _UNAVAILABLE_REASONS[ts_id] = "native parser unavailable"
            return None
        _LANGUAGES[ts_id] = lang
        return lang


def parse_treesitter(
    language_id: str,
    source: str,
    *,
    ts_language: str | None = None,
) -> TreeSitterTree | None:
    ts_id = ts_language or TS_LANGUAGE_IDS.get(language_id)
    if ts_id is None:
        return None
    lang = _language(ts_id)
    if lang is None:
        return None
    encoded = source.encode("utf-8", errors="replace")
    truncated = False
    limit = min(MAX_PARSE_BYTES, settings.max_file_size_bytes)
    if len(encoded) > limit:
        encoded = encoded[:limit]
        truncated = True
    try:
        from tree_sitter import Parser

        parser = Parser(lang)  # type: ignore[arg-type]
        tree = parser.parse(encoded)
    except Exception as exc:
        logger.debug("Tree-sitter parse failed for %s: %s", language_id, exc)
        return None
    return TreeSitterTree(
        language_id=language_id,
        ts_language=ts_id,
        source_bytes=encoded,
        tree=tree,
        truncated=truncated,
    )


def collect_error_spans(root: object) -> tuple[SourceSpan, ...]:
    spans: list[SourceSpan] = []
    stack = [(root, 0)]
    visited = 0
    while stack and visited < MAX_WALK_NODES:
        node, depth = stack.pop()
        visited += 1
        ntype = getattr(node, "type", "")
        if ntype == "ERROR" or getattr(node, "is_missing", False):
            try:
                spans.append(span_from_ts_node(node))
            except Exception:
                continue
        if depth >= MAX_NESTING:
            continue
        children = getattr(node, "children", None) or ()
        for child in children:
            stack.append((child, depth + 1))
    return tuple(spans[:200])
