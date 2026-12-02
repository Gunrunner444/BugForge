"""Regression tests for deterministic, cycle-safe Solidity token inheritance."""

from __future__ import annotations

from app.parsing.model import SyntaxEvent, SyntaxGraph
from app.parsing.solidity_defi import _contract_profiles


def _graph(events: tuple[SyntaxEvent, ...]) -> SyntaxGraph:
    return SyntaxGraph(
        language="solidity",
        file_path="Inheritance.sol",
        source="",
        lines=(),
        events=events,
    )


def test_defi_inheritance_terminates_and_is_declaration_order_independent() -> None:
    # Both declaration orders of a descendant inheriting a conflicting multiple-inheritance
    # parent must terminate and produce identical, unclassified results for parent & descendant.
    child_first = _graph(
        (
            SyntaxEvent("sol_contract", 1, "Child", extra="bases=ERC20, ERC721"),
            SyntaxEvent("sol_contract", 2, "GrandChild", extra="bases=Child"),
            SyntaxEvent("sol_contract", 3, "ERC20", extra="bases="),
            SyntaxEvent("sol_contract", 4, "ERC721", extra="bases="),
        )
    )
    grandchild_first = _graph(
        (
            SyntaxEvent("sol_contract", 1, "GrandChild", extra="bases=Child"),
            SyntaxEvent("sol_contract", 2, "Child", extra="bases=ERC20, ERC721"),
            SyntaxEvent("sol_contract", 3, "ERC721", extra="bases="),
            SyntaxEvent("sol_contract", 4, "ERC20", extra="bases="),
        )
    )
    kinds_a, conf_a = _contract_profiles(child_first)
    kinds_b, conf_b = _contract_profiles(grandchild_first)
    assert kinds_a == kinds_b
    assert conf_a == conf_b
    assert "Child" not in kinds_a
    assert "GrandChild" not in kinds_a
    assert kinds_a["ERC20"] == "erc20"
    assert kinds_a["ERC721"] == "erc721"

    # Cycles terminate cleanly, while single and diamond token inheritance stay classified.
    cyclic_and_diamond = _graph(
        (
            SyntaxEvent("sol_contract", 1, "CycleA", extra="bases=CycleB"),
            SyntaxEvent("sol_contract", 2, "CycleB", extra="bases=CycleA"),
            SyntaxEvent("sol_contract", 3, "Diamond", extra="bases=Left, Right"),
            SyntaxEvent("sol_contract", 4, "Left", extra="bases=ERC20"),
            SyntaxEvent("sol_contract", 5, "Right", extra="bases=ERC20"),
            SyntaxEvent("sol_contract", 6, "ERC20", extra="bases="),
        )
    )
    kinds_c, conf_c = _contract_profiles(cyclic_and_diamond)
    assert "CycleA" not in kinds_c and "CycleB" not in kinds_c
    assert kinds_c["Diamond"] == "erc20"
    assert conf_c["Diamond"] == "strong"
