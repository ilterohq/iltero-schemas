"""The kept-input reader: an input is read only within its size, as the file its digest names, nested no deeper than a
reader follows, as canonical JSON, and as an evaluation input."""

from __future__ import annotations

import json

import pytest

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.context import MAX_INPUT_BYTES, AssuranceContext
from iltero_schemas.models.common.kept_input_reader import (
    INPUT_NOT_CANONICAL,
    INPUT_NOT_GIVEN,
    INPUT_TOO_LARGE,
    NOT_AN_INPUT,
    read_kept_input,
)
from tests.conftest import VECTORS

CONTEXT = canonical_bytes(json.loads((VECTORS / "contexts" / "image" / "plan_artifact.json").read_bytes()))


def test_a_kept_input_as_its_stage_kept_it_is_read() -> None:
    assert isinstance(read_kept_input(CONTEXT, digest(CONTEXT)), AssuranceContext)


@pytest.mark.parametrize(
    ("data", "named", "problem"),
    [
        (None, digest(CONTEXT), INPUT_NOT_GIVEN),
        (CONTEXT, "sha256:" + "0" * 64, INPUT_NOT_GIVEN),
        (b" " * (MAX_INPUT_BYTES + 1), None, INPUT_TOO_LARGE),
        (b"not json", None, INPUT_NOT_CANONICAL),
        (json.dumps(json.loads(CONTEXT), indent=2).encode(), None, INPUT_NOT_CANONICAL),
        (b"[" * 100_000 + b"]" * 100_000, None, NOT_AN_INPUT),
        (canonical_bytes({"tests": []}), None, NOT_AN_INPUT),
    ],
    ids=["not kept", "of another digest", "too large", "not JSON", "not canonical", "nested too deep", "not an input"],
)
def test_a_kept_input_the_reader_refuses_gives_its_problem_and_raises_nothing(
    data: bytes | None, named: str | None, problem: str
) -> None:
    assert read_kept_input(data, named or digest(data or b"")) == problem
