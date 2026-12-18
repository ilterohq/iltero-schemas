"""The paths an assertion reads, and the roots those paths start with."""

from __future__ import annotations

from collections.abc import Iterable

from iltero_schemas.ast.nodes import All, AnyOf, Assertion, Exists, Expr, Not, Path, Predicate
from iltero_schemas.ast.roots import ITEM_ROOT

__all__ = ["paths_read", "roots_read"]


def paths_read(expr: Expr | None) -> Iterable[Path]:
    """Every path ``expr`` reads: the path of each comparison, its operand when that is a path, and the collection
    of each ``exists``."""
    if expr is None:
        return
    if isinstance(expr, Predicate):
        yield expr.path
        if isinstance(expr.operand, Path):
            yield expr.operand
    elif isinstance(expr, All | AnyOf):
        for arg in expr.args:
            yield from paths_read(arg)
    elif isinstance(expr, Not):
        yield from paths_read(expr.arg)
    elif isinstance(expr, Exists):
        yield expr.collection
        yield from paths_read(expr.where)


def roots_read(assertion: Assertion) -> frozenset[str]:
    """The parts of an evaluation input ``assertion`` reads: the first segment of every path in its ``when`` and its
    condition. ``item``, the current element inside an ``exists``, is not a part of the input."""
    return frozenset(
        path.root for path in (*paths_read(assertion.when), *paths_read(assertion.assert_)) if path.root != ITEM_ROOT
    )
