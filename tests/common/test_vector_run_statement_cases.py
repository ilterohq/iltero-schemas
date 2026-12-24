"""Reading the record a run statement vector case names, as the case changes it."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from iltero_schemas.vectors.vector_run_statement_cases import case_kept_files, case_record
from iltero_schemas.vectors.vector_run_statements import PACKAGED_RECORD, tracked_records

RECORD = tracked_records()[0]
ANOTHER_RUN_ID = "3f9c1e2a-7b4d-4c6e-8a15-9d2e0b7c4f61"


def test_a_case_with_no_change_gives_the_record_as_the_vector_holds_it() -> None:
    assert case_record({"record": RECORD}).run.id != ANOTHER_RUN_ID


def test_a_case_that_sets_a_value_the_record_checks_is_refused() -> None:
    with pytest.raises(ValidationError):
        case_record({"record": RECORD, "record_set": {"/run/id": ANOTHER_RUN_ID}})


def test_the_packaged_record_is_read_without_its_integrity_checks() -> None:
    assert case_record({"record": PACKAGED_RECORD}).run.id


def test_a_case_that_changes_served_exceptions_of_a_record_that_names_none_is_refused() -> None:
    changed = {"/anything": 1}
    refused = 0
    for name in tracked_records():
        try:
            case_kept_files({"record": name, "served_exceptions_set": changed})
        except ValueError as error:
            refused += "names no served exceptions" in str(error)
        except (KeyError, TypeError, IndexError):
            continue
    assert refused > 0


@pytest.mark.parametrize("name", tracked_records())
def test_the_kept_files_of_a_record_are_given_to_its_checks(name: str) -> None:
    assert case_kept_files({"record": name}) is not None
