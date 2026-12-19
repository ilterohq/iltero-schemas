"""What a reader found in an audit package: a record reading has a reason it was not checked exactly when it has no
report."""

from __future__ import annotations

from dataclasses import replace

import pytest

from iltero_schemas.models.common.report_trust import WITH_A_PROBLEM_REASONS
from tests.common.population_inputs import inputs

CHECKED = "a_deployed_run"
FAILED = "a_record_that_fails_its_integrity_check"
UNREAD = "a_record_that_cannot_be_read"


def test_a_record_reading_without_a_report_names_why_it_was_not_checked() -> None:
    (record,) = inputs(CHECKED).runs[0].records
    with pytest.raises(RuntimeError, match="reason it was not checked exactly when it has no report"):
        replace(record, report=None, not_checked_because=None)


def test_a_record_reading_with_a_report_names_no_reason_it_was_not_checked() -> None:
    (record,) = inputs(CHECKED).runs[0].records
    with pytest.raises(RuntimeError, match="reason it was not checked exactly when it has no report"):
        replace(record, not_checked_because="record_not_read")


def test_a_record_states_its_claims_only_when_it_was_checked_and_had_no_problem() -> None:
    (checked,) = inputs(CHECKED).runs[0].records
    (failed,) = inputs(FAILED).runs[0].records
    (unread,) = inputs(UNREAD).runs[0].records
    assert checked.claims is checked.car and checked.has_a_problem is None
    assert failed.claims is None and failed.has_a_problem == "integrity_failed"
    assert unread.claims is None and unread.has_a_problem is None


def test_the_reasons_of_a_record_that_has_a_problem_are_the_verifiers_reasons_with_a_problem() -> None:
    assert WITH_A_PROBLEM_REASONS == {
        "run_statement_does_not_hold",
        "refused_by_server",
        "not_checked_by_the_server",
        "integrity_failed",
    }
