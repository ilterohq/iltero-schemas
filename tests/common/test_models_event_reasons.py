"""The reasons an evaluation has the status it has."""

from __future__ import annotations

from typing import get_args

from iltero_schemas.models.common.event_reasons import (
    EVALUATOR_FAULT_REASONS,
    REASONS_OF_ONE_CHECK,
    STATUS_REASONS,
    STATUS_SEVERITY,
)
from iltero_schemas.models.common.fields import Status


def test_the_status_order_ranks_every_status_once() -> None:
    assert sorted(STATUS_SEVERITY) == sorted(get_args(Status))


def test_every_evaluator_fault_reason_is_a_reason_of_its_status() -> None:
    for status, reasons in EVALUATOR_FAULT_REASONS.items():
        assert reasons <= STATUS_REASONS[status]


def test_a_reason_only_one_check_gives_is_a_reason_of_the_unknown_status() -> None:
    assert set(REASONS_OF_ONE_CHECK) <= STATUS_REASONS["unknown"]


def test_every_error_but_a_report_that_cannot_be_read_is_a_fault_of_the_evaluator_or_its_policy() -> None:
    assert STATUS_REASONS["error"] - EVALUATOR_FAULT_REASONS["error"] == {"adapter_parse_failure"}
