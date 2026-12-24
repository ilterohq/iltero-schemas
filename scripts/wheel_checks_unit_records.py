"""The checks of ``check_wheel_verifies.py`` over the stage inputs an image record gives and the records of one unit."""

from __future__ import annotations

from typing import Any

from wheel_check_support import cases, require

from iltero_schemas.change_types.image.evaluation_input import NotBuilt, StageInputs
from iltero_schemas.vectors.evaluation_input_cases import run_case
from iltero_schemas.vectors.unit_record_cases import problems_of_case


def _inputs_are_as_the_case_says(case: dict[str, Any]) -> bool:
    expect = case["expect"]
    if "error" in expect:
        try:
            run_case(case)
        except RuntimeError as error:
            return bool(str(error) == expect["error"])
        return False
    result = run_case(case)
    if "built" in expect:
        return (
            isinstance(result, StageInputs)
            and sorted(result.parts_by_the_pipelines_word) == expect["parts_by_the_pipelines_word"]
        )
    return isinstance(result, NotBuilt) and (str(result.reason), result.where) == (expect["reason"], expect["where"])


def check_evaluation_inputs() -> None:
    for path, case in cases("evaluation_inputs", change_types=("image",)):
        require(_inputs_are_as_the_case_says(case), path)


def check_unit_records() -> None:
    for path, case in cases("unit_records", change_types=("image",)):
        found = problems_of_case(case)
        require([[each.where, each.problem.value] for each in found] == case["problems"], path)
        require([each.reference_counts for each in found] == case["reference_counts"], path)
