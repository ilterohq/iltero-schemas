"""The kept-assertion check's conformance cases: each names a record, the assertion document edited in the files its
reader is given and the problems ``kept_assertion_applicability_problems`` lists."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.change_types.common.kept_assertion_applicability import kept_assertion_applicability_problems
from iltero_schemas.vectors.kept_assertion_applicability_cases import edited_assertion_case
from tests.conftest import VECTORS

CASES: list[dict[str, Any]] = json.loads(
    (VECTORS / "kept_assertion_applicability" / "image" / "cases.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_kept_assertion_check_lists_the_problems_each_case_names(case: dict[str, Any]) -> None:
    car, files = edited_assertion_case(case)
    assert [list(problem) for problem in kept_assertion_applicability_problems(car, files)] == case["problems"]
