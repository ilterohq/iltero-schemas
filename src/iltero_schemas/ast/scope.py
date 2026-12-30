"""The scope guard a change or deployment target's selectors add to its ``when``.

A process target that names ``resources`` is in scope only when the change
touches a resource one of its selectors picks. The compiler writes that guard
from the selectors, so no assertion writes resource categories into its own logic: a
resource of the selector's provider whose ``category`` is one of its categories. A
resource of that provider whose category is the unknown marker makes the guard
unknown rather than false, so a type a tool's adapter could not name never takes
a change out of scope.
"""

from __future__ import annotations

from iltero_schemas.ast.nodes import All, AnyOf, Exists, Expr, Literal, Operator, Path, Predicate, Selector, Target
from iltero_schemas.models.common.assertion import TargetKind

__all__ = ["SCOPED_KINDS", "scope_guard"]

SCOPED_KINDS = frozenset({TargetKind.CHANGE, TargetKind.DEPLOYMENT})
_RESOURCES = Path(("change", "resources"))


def _equal(path: str, value: str) -> Predicate:
    return Predicate(Path(tuple(path.split("."))), Operator.EQUAL, Literal(value))


def _among(path: str, values: tuple[str, ...]) -> Predicate:
    return Predicate(Path(tuple(path.split("."))), Operator.IN, Literal(values))


def _picks(selector: Selector) -> Expr:
    picked = All((_equal("item.provider", selector.provider), _among("item.category", selector.categories)))
    return Exists(_RESOURCES, picked)


def scope_guard(target: Target) -> Expr | None:
    """The guard that a change or deployment target is in scope; None when its target names no resources."""
    if target.kind not in SCOPED_KINDS or not target.selectors:
        return None
    picks = tuple(_picks(selector) for selector in target.selectors)
    return picks[0] if len(picks) == 1 else AnyOf(picks)
