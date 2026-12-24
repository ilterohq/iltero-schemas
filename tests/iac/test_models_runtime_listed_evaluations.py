"""The evaluations a runtime check's record lists itself: the ones that did not pass, failures first."""

from __future__ import annotations

import json

import pytest

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.change_types import IacRuntimeCheck
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.iac import runtime_listed_evaluations
from iltero_schemas.models.iac.runtime_check_rows import RuntimeCheckRow
from iltero_schemas.models.iac.runtime_evaluation_files import EVALUATION_FILES, RuntimeEvaluation
from iltero_schemas.models.iac.runtime_listed_evaluations import (
    LISTED_STATUS_ORDER,
    ListedEvaluationsSoFar,
    listed_evaluations,
    listed_key,
    listed_problems,
)
from iltero_schemas.vectors.runtime_evaluation_file_cases import generated_evaluation
from tests.conftest import VECTORS

FAILED_AND_MISSED = "iac/tracked_run_runtime_check_failed_and_missed_instance"


def _evaluation(index: int, status: str) -> RuntimeEvaluation:
    reason = "subject_unresolved" if status == "not_evaluated" else None
    return generated_evaluation(index).model_copy(update={"status": status, "status_reason": reason})


def test_the_evaluations_that_failed_come_first_then_those_that_could_not_be_decided() -> None:
    mixed = [_evaluation(index, status) for index, status in enumerate(["pass", "unknown", "fail", "error", "fail"])]
    listed = listed_evaluations(mixed)
    assert [each.status for each in listed] == ["fail", "fail", "error", "unknown"]
    assert [listed_key(each) for each in listed] == sorted(listed_key(each) for each in listed)


def test_an_evaluation_that_passed_or_did_not_apply_is_not_listed() -> None:
    assert listed_evaluations([_evaluation(0, "pass"), _evaluation(1, "not_applicable")]) == []


def test_the_list_stops_at_the_most_evaluations_it_may_hold(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runtime_listed_evaluations, "LISTED_EVALUATIONS_MAX_COUNT", 3)
    many = [_evaluation(index, "fail" if index % 2 else "unknown") for index in range(10)]
    listed = listed_evaluations(many)
    assert [each.status for each in listed] == ["fail", "fail", "fail"]


def test_the_list_stops_at_the_most_bytes_it_may_hold(monkeypatch: pytest.MonkeyPatch) -> None:
    many = [_evaluation(index, "fail") for index in range(10)]
    one = len(listed_evaluations(many[:1]))
    assert one == 1
    monkeypatch.setattr(runtime_listed_evaluations, "LISTED_EVALUATIONS_MAX_BYTES", 700)
    assert 0 < len(listed_evaluations(many)) < 10


def test_the_list_is_the_same_whatever_order_the_evaluations_come_in() -> None:
    many = [_evaluation(index, status) for index, status in enumerate(["fail", "error", "unknown", "fail"])]
    assert listed_evaluations(many) == listed_evaluations(many[::-1])


def test_the_statuses_of_the_list_are_those_that_did_not_pass() -> None:
    assert set(LISTED_STATUS_ORDER) == {"fail", "error", "unknown", "not_evaluated"}


def _sample() -> tuple[list[RuntimeEvaluation], list[RuntimeCheckRow]]:
    document = json.loads((VECTORS / "records" / f"{FAILED_AND_MISSED}.json").read_text(encoding="utf-8"))
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert isinstance(car.change, IacRuntimeCheck)
    return car.change.evaluations.failed_or_undecided, car.change.evaluations.checks


def test_the_list_a_sample_record_holds_agrees_with_its_rows() -> None:
    listed, rows = _sample()
    assert listed
    assert listed_problems(listed, rows) == []


def test_a_list_is_refused_when_it_is_not_in_order_or_holds_what_passed_or_what_no_row_counts() -> None:
    listed, rows = _sample()
    assert "strictly increasing order" in " ".join(listed_problems([*listed, listed[0]], rows))
    assert "only evaluations that failed or could not be decided" in " ".join(
        listed_problems([_evaluation(0, "pass")], rows)
    )
    assert "one of the evaluations its check's row counts" in " ".join(listed_problems([_evaluation(0, "fail")], rows))


def test_the_bytes_of_a_list_are_counted_without_writing_it_again_for_each_entry() -> None:
    many = [_evaluation(index, "fail") for index in range(5)]
    written = len(canonical_bytes([EVALUATION_FILES.dump(each) for each in many]))
    assert runtime_listed_evaluations._written(many) == written


def test_a_list_longer_in_bytes_than_a_list_may_be_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    listed, rows = _sample()
    monkeypatch.setattr(runtime_listed_evaluations, "LISTED_EVALUATIONS_MAX_BYTES", 100)
    assert any("bytes of evaluations" in problem for problem in listed_problems(listed, rows))


def test_a_list_that_lists_nothing_beside_an_evaluation_that_failed_is_refused() -> None:
    _, rows = _sample()
    assert any("lists the first evaluation that did not pass" in problem for problem in listed_problems([], rows))


def test_a_list_that_skips_an_evaluation_of_an_earlier_status_beside_one_of_a_later_status_is_refused() -> None:
    listed, rows = _sample()
    later = listed[0].model_copy(update={"status": "unknown", "status_reason": "scanner_result_unresolved"})
    outcomes = sorted(
        [
            *rows[0].outcomes,
            rows[0].outcomes[0].model_copy(update={"status": "unknown", "status_reason": "scanner_result_unresolved"}),
        ],
        key=lambda outcome: outcome.order,
    )
    counted = [rows[0].model_copy(update={"outcomes": outcomes})]
    problems = listed_problems([later], counted)
    assert "the record lists an evaluation only when it lists every one that comes before it" in problems


def test_the_list_worked_out_one_evaluation_at_a_time_is_the_list_of_all_of_them(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(runtime_listed_evaluations, "LISTED_EVALUATIONS_MAX_COUNT", 3)
    statuses = ["fail", "unknown", "error", "pass", "fail", "unknown", "fail", "error", "fail", "unknown", "fail"]
    many = [_evaluation(index, status) for index, status in enumerate(statuses * 3)]
    shuffled = [many[position * 7 % len(many)] for position in range(len(many))]
    assert sorted(map(id, shuffled)) == sorted(map(id, many))
    so_far = ListedEvaluationsSoFar()
    for evaluation in shuffled:
        so_far.see(evaluation)
        # The most it holds is twice what a list may hold, whatever it has been given.
        assert len(so_far._candidates) < 2 * 3  # noqa: SLF001
    assert so_far.evaluations() == listed_evaluations(many)
