"""Edits to the evaluations of a runtime check that the models refuse as soon as the evaluation files are written."""

import copy
from typing import Any

import pytest

from tests.iac.runtime_records import keep_events, with_events

TRACKED = "iac/tracked_run_runtime_check"
WITHOUT_SCANNER_CHECK = "iac/tracked_run_runtime_check_assertion_without_a_scanner_check"
FILES = {"units/database/runtime/bundle.tar.gz": b""}


def _kept(name: str, edit: Any) -> None:
    document = copy.deepcopy(with_events(name))
    edit(document["events"])
    keep_events(document, FILES)


def _status(events: list[dict[str, Any]]) -> None:
    events[0]["evaluation"]["status"] = "pass"


def _scanner_checks(events: list[dict[str, Any]]) -> None:
    events[0]["provenance"]["scanner_checks"]["digest"] = "sha256:" + "a" * 64


def _not_applicable(events: list[dict[str, Any]]) -> None:
    events[0]["evaluation"].update(status="not_applicable", status_reason="no_subject_in_scope")


@pytest.mark.parametrize(
    ("name", "edit", "message"),
    [
        (TRACKED, _status, "an evaluation fails exactly when a check failed"),
        (TRACKED, _scanner_checks, "say differently what the check's row says once"),
        (TRACKED, _not_applicable, "a subject has no key and no identity exactly when no subject was in scope"),
        (WITHOUT_SCANNER_CHECK, _status, "a status of pass has no status_reason"),
    ],
    ids=[
        "a_changed_status_that_no_failed_check_backs",
        "one_evaluation_naming_another_scanner_checks_entry",
        "one_of_a_checks_evaluations_not_applicable_beside_a_scanner_decided_one",
        "an_assertion_no_scanner_check_decides_that_passes",
    ],
)
def test_an_edit_of_the_evaluations_that_no_row_can_state_is_refused_when_the_files_are_written(
    name: str, edit: Any, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        _kept(name, edit)
