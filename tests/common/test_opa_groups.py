"""The inputs of one assertion are cut into groups by their number and their size."""

from __future__ import annotations

from typing import get_args

import pytest

from iltero_schemas.models.common.context import MAX_INPUT_BYTES
from iltero_schemas.opa.groups import (
    FAILURES_ONE_INPUT_CAN_CAUSE,
    INPUT_LARGER_THAN_A_GROUP,
    evaluation_groups,
    needs_a_process_for_each_input,
)
from iltero_schemas.opa.limits import EVALUATIONS_PER_PROCESS, INPUT_BYTES_PER_PROCESS
from iltero_schemas.opa.output import EvaluatorFailure, FailureReason, PolicyAnswer

HALF = INPUT_BYTES_PER_PROCESS // 2


def test_no_input_makes_no_group() -> None:
    assert evaluation_groups([]) == []


def test_small_inputs_are_cut_by_their_number() -> None:
    assert evaluation_groups([1] * EVALUATIONS_PER_PROCESS) == [range(0, EVALUATIONS_PER_PROCESS)]
    assert evaluation_groups([1] * (EVALUATIONS_PER_PROCESS + 1)) == [
        range(0, EVALUATIONS_PER_PROCESS),
        range(EVALUATIONS_PER_PROCESS, EVALUATIONS_PER_PROCESS + 1),
    ]


def test_large_inputs_are_cut_by_the_bytes_they_take_together() -> None:
    assert evaluation_groups([HALF, HALF]) == [range(0, 2)]
    assert evaluation_groups([HALF, HALF, 1]) == [range(0, 2), range(2, 3)]
    assert evaluation_groups([HALF, HALF + 1, HALF]) == [range(0, 1), range(1, 2), range(2, 3)]


def test_every_input_is_in_one_group_in_order() -> None:
    sizes = [(position * 7919) % MAX_INPUT_BYTES for position in range(500)]
    groups = evaluation_groups(sizes)
    assert [position for group in groups for position in group] == list(range(500))
    assert all(len(group) <= EVALUATIONS_PER_PROCESS for group in groups)
    assert all(sum(sizes[position] for position in group) <= INPUT_BYTES_PER_PROCESS for group in groups)


def test_the_largest_input_an_evaluation_reads_fits_in_a_group_and_a_larger_one_than_a_group_is_refused() -> None:
    assert MAX_INPUT_BYTES <= INPUT_BYTES_PER_PROCESS
    assert evaluation_groups([INPUT_BYTES_PER_PROCESS]) == [range(0, 1)]
    with pytest.raises(ValueError) as refused:
        evaluation_groups([1, INPUT_BYTES_PER_PROCESS + 1])
    assert str(refused.value) == INPUT_LARGER_THAN_A_GROUP


PASS = PolicyAnswer(None, "pass", "words", {})


def test_a_group_is_run_again_input_by_input_for_a_failure_one_input_can_cause() -> None:
    for reason in get_args(FailureReason):
        failure = EvaluatorFailure(reason, None)
        assert needs_a_process_for_each_input([failure] * 2) is (reason in FAILURES_ONE_INPUT_CAN_CAUSE)
        assert not needs_a_process_for_each_input([failure])
        assert not needs_a_process_for_each_input([failure, PASS])
    assert not needs_a_process_for_each_input([])
