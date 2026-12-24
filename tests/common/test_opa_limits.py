"""The limits an evaluation runs under, and the budget the server allows itself."""

from __future__ import annotations

from iltero_schemas.compiler.limits import OBSERVATIONS_MAX_BYTES, REASON_MAX_BYTES
from iltero_schemas.models.common.event_reasons import MAX_TIMEOUT_SECONDS
from iltero_schemas.opa.limits import (
    ANSWER_BUDGET_BYTES,
    EVALUATOR_MEMORY_BYTES,
    EVALUATOR_MEMORY_MIN_BYTES,
    EVALUATOR_TIMEOUT_MIN_SECONDS,
    EVALUATOR_TIMEOUT_SECONDS,
    PROCESS_OUTPUT_OVERHEAD_BYTES,
    SERVER_EVALUATOR_MEMORY_BYTES,
    SERVER_EVALUATOR_TIMEOUT_SECONDS,
    process_output_limit_bytes,
)


def test_the_server_timeout_budget_is_four_times_the_runners() -> None:
    assert SERVER_EVALUATOR_TIMEOUT_SECONDS == 4 * EVALUATOR_TIMEOUT_SECONDS


def test_the_server_memory_budget_is_twice_the_runners() -> None:
    assert SERVER_EVALUATOR_MEMORY_BYTES == 2 * EVALUATOR_MEMORY_BYTES


def test_the_answer_budget_is_derived_from_the_output_limits() -> None:
    assert ANSWER_BUDGET_BYTES == 2 * (OBSERVATIONS_MAX_BYTES + REASON_MAX_BYTES + 1024)
    assert ANSWER_BUDGET_BYTES == 1_054_720


def test_the_process_output_cap_is_the_overhead_plus_one_budget_per_input() -> None:
    assert process_output_limit_bytes(0) == PROCESS_OUTPUT_OVERHEAD_BYTES
    assert process_output_limit_bytes(3) == PROCESS_OUTPUT_OVERHEAD_BYTES + 3 * ANSWER_BUDGET_BYTES


def test_the_limits_a_program_may_ask_for_hold_the_runners_own() -> None:
    assert EVALUATOR_TIMEOUT_MIN_SECONDS <= EVALUATOR_TIMEOUT_SECONDS <= MAX_TIMEOUT_SECONDS
    assert EVALUATOR_MEMORY_MIN_BYTES <= EVALUATOR_MEMORY_BYTES
