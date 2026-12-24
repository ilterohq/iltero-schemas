"""The unit records conformance cases: each lists the records of one unit, each a sample record cut after a stage and
edited, and the disagreements ``unit_records_problems`` lists."""

from __future__ import annotations

import json
from typing import Any

import pytest

from tests.common.unit_records_cases import CASES_FILE, disagreements

CASES: list[dict[str, Any]] = json.loads(CASES_FILE.read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_records_of_a_unit_disagree_where_the_case_says(case: dict[str, Any]) -> None:
    assert [[found.where, found.problem.value] for found in disagreements(case)] == case["problems"]
    assert [found.reference_counts for found in disagreements(case)] == case["reference_counts"]


def test_the_cases_hold_an_agreeing_set_and_each_way_to_disagree() -> None:
    listed = {problem for case in CASES for _, problem in case["problems"]}
    assert listed == {
        "carried_stage_differs",
        "change_part_differs",
        "evidence_entry_missing",
        "evidence_entry_differs",
        "fixed_part_differs",
    }
    assert any(not case["problems"] for case in CASES)
