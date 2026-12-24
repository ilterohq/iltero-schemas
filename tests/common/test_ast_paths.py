"""The paths an assertion reads and the roots they start with (``paths_read``, ``roots_read``)."""

from __future__ import annotations

from dataclasses import replace

from iltero_schemas.assertions.paths import SHIPPED_DOCUMENTS
from iltero_schemas.ast import (
    All,
    Assertion,
    Exists,
    Literal,
    Not,
    Operator,
    Path,
    Predicate,
    parse,
    paths_read,
    roots_read,
)

AT_LEAST_ONE_RAN = "ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN"


def _starter(assertion_id: str) -> Assertion:
    return parse(SHIPPED_DOCUMENTS[assertion_id].read_text(encoding="utf-8"))


def _equals(*segments: str, to: Path | None = None) -> Predicate:
    return Predicate(Path(segments), Operator.EQUAL, to or Literal(1))


def test_a_path_is_read_in_every_position_an_expression_holds_one() -> None:
    expr = All(
        (
            _equals("a", "x"),
            Not(_equals("b", "x", to=Path(("c", "y")))),
            Exists(Path(("d", "items")), _equals("item", "z")),
        )
    )
    assert [path.dotted() for path in paths_read(expr)] == ["a.x", "b.x", "c.y", "d.items", "item.z"]


def test_no_expression_reads_no_path() -> None:
    assert list(paths_read(None)) == []


def test_the_roots_an_assertion_reads_are_those_of_its_guard_and_of_its_condition() -> None:
    assertion = replace(_starter(AT_LEAST_ONE_RAN), when=_equals("source", "x"), assert_=_equals("tests", "y"))
    assert roots_read(assertion) == {"source", "tests"}


def test_item_is_not_a_root_an_assertion_reads() -> None:
    assertion = replace(
        _starter(AT_LEAST_ONE_RAN), when=None, assert_=Exists(Path(("tests", "reports")), _equals("item", "passed"))
    )
    assert roots_read(assertion) == {"tests"}
