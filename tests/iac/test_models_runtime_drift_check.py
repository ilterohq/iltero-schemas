"""The drift check of a runtime check's record: its rules with the record, its rules with the files the record kept, and
the ``check_after_deployment`` result it gives (``models.iac.runtime_drift_check``)."""

from __future__ import annotations

import copy
import dataclasses
import json
from typing import Any

import pytest

from iltero_schemas.change_types import ACTIVITIES, IacRuntimeCheck
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.verification import PropertyResult
from iltero_schemas.models.iac.runtime_drift_check import (
    DRIFT_CHECK_DOES_NOT_MATCH,
    DRIFT_CHECK_SUPPLIED_BY_THE_PIPELINE,
    NO_DRIFT_CHECK_SUPPLIED,
    check_runtime_drift_check,
    runtime_drift_check_problems,
    runtime_drift_check_results,
)
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from iltero_schemas.vectors.vector_reports import vector_report
from tests.common.scanner_reports import record_results_of
from tests.conftest import VECTORS
from tests.server_runs import verify_es256

BASE = "iac/tracked_run_runtime_check"
LOCAL = "iac/local_run_runtime_check"
EMPTY = "iac/tracked_run_runtime_check_empty_reading"
DRIFT = "iac/tracked_run_runtime_check_with_a_drift_check"
MOVED = "iac/tracked_run_runtime_check_drift_state_moved"
WITHHELD = "iac/tracked_run_runtime_check_drift_on_a_withheld_address"
# The unit's applied identities document is recorded at 10:00:00 on 3 December, and the runtime stage observed at
# 21:10:00 on 4 December.
LISTED_AT_THE_FIRST_INSTANT = "2026-12-03T09:55:00Z"
OBSERVED_AT = "2026-12-04T21:10:00.000Z"


def _document(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    return document


def _car(name: str) -> tuple[CAR, IacRuntimeCheck, KeptFiles]:
    document = _document(name)
    car = CAR.model_validate(document)
    assert isinstance(car.change, IacRuntimeCheck)
    return car, car.change, reader_kept_files(document, kept_files_of(name))


def _with(body: IacRuntimeCheck, **changes: Any) -> IacRuntimeCheck:
    """``body`` with the fields of its drift check in ``changes`` replaced, whether or not they hold together."""
    assert body.drift_check is not None
    return body.model_copy(update={"drift_check": body.drift_check.model_copy(update=changes)})


def _problems(body: IacRuntimeCheck, name: str = DRIFT, **changes: Any) -> list[tuple[str, str]]:
    car, _, files = _car(name)
    return runtime_drift_check_problems(car, _with(body, **changes) if changes else body, files)


def test_a_runtime_check_with_no_drift_check_names_null() -> None:
    for name in (BASE, LOCAL):
        assert _document(name)["change"]["drift_check"] is None


def test_a_drift_check_of_a_unit_served_no_applied_identities_document_is_refused() -> None:
    car, body, _ = _car(DRIFT)
    unserved = body.model_copy(
        update={"applied_identities": [e for e in body.applied_identities if e.unit != car.unit]}
    )
    with pytest.raises(ValueError, match="only when its unit was served an applied identities document"):
        check_runtime_drift_check(car, unserved)


def test_a_runtime_check_of_a_run_the_tool_opened_carries_no_drift_check() -> None:
    _, drifted, _ = _car(DRIFT)
    car, body, _ = _car(LOCAL)
    check_runtime_drift_check(car, body)
    with pytest.raises(ValueError, match="only when its unit was served an applied identities document"):
        check_runtime_drift_check(car, body.model_copy(update={"drift_check": drifted.drift_check}))


def test_a_drift_check_of_a_tracked_run_names_keyed_reading_digests() -> None:
    car, body, _ = _car(DRIFT)
    check_runtime_drift_check(car, body)
    with pytest.raises(ValueError, match="by its keyed digest"):
        check_runtime_drift_check(car, _with(body, first_reading_digest=None, second_reading_digest=None))


def test_a_first_reading_300_seconds_before_the_document_was_recorded_is_accepted() -> None:
    car, body, _ = _car(DRIFT)
    check_runtime_drift_check(car, _with(body, first_reading_at=LISTED_AT_THE_FIRST_INSTANT))


def test_a_first_reading_301_seconds_before_the_document_was_recorded_is_refused() -> None:
    car, body, _ = _car(DRIFT)
    with pytest.raises(ValueError, match="was first read no earlier than its unit's applied identities document"):
        check_runtime_drift_check(car, _with(body, first_reading_at="2026-12-03T09:54:59Z"))


def test_a_second_reading_at_the_stage_observed_time_is_accepted() -> None:
    car, body, _ = _car(DRIFT)
    check_runtime_drift_check(car, _with(body, second_reading_at=OBSERVED_AT))


def test_a_second_reading_after_the_stage_observed_is_refused() -> None:
    car, body, _ = _car(DRIFT)
    with pytest.raises(ValueError, match="observed no earlier than the drift check's second reading"):
        check_runtime_drift_check(car, _with(body, second_reading_at="2026-12-04T21:10:00.000000001Z"))


def test_a_reading_that_reconciles_with_a_state_that_moved_has_no_problem() -> None:
    _, body, _ = _car(MOVED)
    assert body.drift_check is not None
    assert body.drift_check.addresses_not_in_the_applied_identities and body.drift_check.addresses_not_in_the_state
    assert _problems(body, MOVED) == []


def test_a_count_that_does_not_reconcile_is_a_problem() -> None:
    _, body, _ = _car(DRIFT)
    assert _problems(body) == []
    (where, what), *rest = _problems(body, resources_read=6)
    assert (where, rest) == ("change.drift_check", [])
    assert what.startswith("read the resources the unit's applied identities document lists")


def test_an_address_not_in_the_state_that_the_document_does_not_list_is_a_problem() -> None:
    _, body, _ = _car(DRIFT)
    found = _problems(body, addresses_not_in_the_state=["aws_s3_bucket.logs"])
    assert [what for _, what in found] == [
        "names as not in the state only addresses the unit's applied identities document lists"
    ]


def test_an_address_not_in_the_applied_identities_that_the_document_lists_is_a_problem() -> None:
    _, body, _ = _car(DRIFT)
    found = _problems(body, addresses_not_in_the_applied_identities=["aws_vpc.database"])
    assert (
        "names as not in the applied identities only addresses the unit's applied identities document does not list"
        in [what for _, what in found]
    )


def test_a_drifted_address_the_readings_did_not_read_is_a_problem() -> None:
    _, body, _ = _car(DRIFT)
    assert body.drift_check is not None
    drifted = body.drift_check.differences[0].model_copy(update={"address": "aws_s3_bucket.logs"})
    found = _problems(body, differences=[drifted])
    assert [what for _, what in found] == ["names as different only resources the readings read"]
    first_only = _problems(body, first_reading_only_differences=[drifted])
    assert [what for _, what in first_only] == ["names as different only resources the readings read"]
    empty_tags_only = _problems(body, empty_tags_only_differences=["aws_s3_bucket.logs"])
    assert [what for _, what in empty_tags_only] == ["names as different only resources the readings read"]


def test_a_withheld_address_counts_as_listed() -> None:
    _, body, _ = _car(WITHHELD)
    assert body.drift_check is not None
    drifted = body.drift_check.differences[0].address
    assert [entry for entry in body.applied_identities if drifted in entry.withheld_addresses]
    assert _problems(body, WITHHELD) == []


def test_an_empty_reading_with_a_drift_check_is_checked() -> None:
    _, drifted, _ = _car(DRIFT)
    car, empty, files = _car(EMPTY)
    assert empty.read_at is None
    body = empty.model_copy(update={"drift_check": drifted.drift_check})
    assert runtime_drift_check_problems(car, body, files) == []
    assert runtime_drift_check_problems(car, _with(body, resources_read=6), files)


def test_no_drift_check_is_not_assessed_no_drift_check_supplied() -> None:
    car, body, files = _car(BASE)
    assert dict(runtime_drift_check_results(car, body, files)) == {NO_DRIFT_CHECK_SUPPLIED: None}
    assert NO_DRIFT_CHECK_SUPPLIED == ("not_assessed", "no_drift_check_supplied")


def _record_results(document: dict[str, Any], name: str) -> dict[str, PropertyResult]:
    files = reader_kept_files(document, kept_files_of(name))
    return record_results_of(CAR.model_validate(document), files, finished=False)


def test_a_drift_problem_fails_check_after_deployment_and_leaves_scanner_reports() -> None:
    document = copy.deepcopy(_document(DRIFT))
    untouched = _record_results(document, DRIFT)
    document["change"]["drift_check"]["resources_read"] = 6
    found = _record_results(document, DRIFT)
    assert (found["check_after_deployment"].state, found["check_after_deployment"].reason) == DRIFT_CHECK_DOES_NOT_MATCH
    detail = found["check_after_deployment"].detail
    assert detail is not None and detail.startswith("change.drift_check read the resources")
    assert found["scanner_reports"] == untouched["scanner_reports"]


def test_a_matching_drift_check_is_claimed_by_record() -> None:
    document = _document(DRIFT)
    found = _record_results(document, DRIFT)["check_after_deployment"]
    assert (found.state, found.reason) == DRIFT_CHECK_SUPPLIED_BY_THE_PIPELINE
    assert DRIFT_CHECK_SUPPLIED_BY_THE_PIPELINE == ("claimed_by_record", "drift_check_supplied_by_the_pipeline")


def test_every_activity_but_the_runtime_check_has_no_drift_check_results() -> None:
    assert {name for name, activity in ACTIVITIES.items() if activity.drift_check_results is not None} == {
        "iac_runtime_check"
    }


DELETED = "iac/tracked_run_runtime_check_drift_on_a_resource_deleted_outside_terraform"


def test_a_drifted_address_listed_as_not_in_the_state_is_refused() -> None:
    _, body, _ = _car(DRIFT)
    assert body.drift_check is not None
    drifted = body.drift_check.differences[0].address
    found = _problems(body, addresses_not_in_the_state=[drifted], resources_read=6)
    assert [what for _, what in found] == ["names as different only resources the readings read"]


def test_a_resource_deleted_outside_terraform_is_read_and_drifted() -> None:
    _, body, _ = _car(DELETED)
    assert body.drift_check is not None
    assert [(each.address, each.difference) for each in body.drift_check.differences] == [
        ("aws_db_instance.passes", "deleted")
    ]
    assert body.drift_check.addresses_not_in_the_state == [] and body.drift_check.resources_read == 7
    assert _problems(body, DELETED) == []


def test_a_drift_check_whose_applied_identities_document_the_files_do_not_give_does_not_match() -> None:
    car, body, files = _car(DRIFT)
    unread = dataclasses.replace(files, identities={})
    unreadable = "the unit's applied identities document is not one the files give"
    assert runtime_drift_check_problems(car, body, unread) == [("change.drift_check", unreadable)]
    assert dict(runtime_drift_check_results(car, body, unread)) == {
        DRIFT_CHECK_DOES_NOT_MATCH: f"change.drift_check {unreadable}"
    }


def test_a_drift_check_whose_unit_document_is_not_as_long_as_the_register_says_is_refused_for_its_length() -> None:
    car, body, files = _car(DRIFT)
    entry = next(each for each in body.applied_identities if each.unit == car.unit)
    held = files.identities[entry.digest]
    longer = dataclasses.replace(files, identities={**files.identities, entry.digest: held + b" "})
    assert runtime_drift_check_problems(car, body, longer) == [
        (
            "change.drift_check",
            "the unit's applied identities document is not as long as the evidence register says: "
            f"it holds {len(held) + 1} bytes, the register gives {len(held)}",
        )
    ]


def test_a_drift_check_of_a_record_resolved_against_other_documents_than_the_statement_fails_the_check_after() -> None:
    case = "iac/statement_of_a_runtime_check_with_a_drift_check_whose_applied_identities_are_not_the_records"
    found = vector_report(
        "iac", {"every_accepted_record_required": False, "record": {"run_statement_case": case}}, verify_es256
    ).properties
    assert (found.check_after_deployment.state, found.check_after_deployment.reason) == (
        "failed",
        "another_applied_identities",
    )
    without = "iac/statement_of_a_runtime_check_whose_applied_identities_are_not_the_records"
    other = vector_report(
        "iac", {"every_accepted_record_required": False, "record": {"run_statement_case": without}}, verify_es256
    ).properties
    assert (other.check_after_deployment.state, other.check_after_deployment.reason) == NO_DRIFT_CHECK_SUPPLIED


def test_a_drift_check_a_run_statement_holds_for_stays_the_pipelines_claim_at_policy_enforced() -> None:
    source = {
        "every_accepted_record_required": False,
        "record": {"vector": f"{DRIFT}.json"},
        "run_statement": {"vector": f"{DRIFT}.json"},
    }
    report = vector_report("iac", source, verify_es256)
    assert report.trust_level.level == "policy_enforced"
    found = report.properties.check_after_deployment
    assert (found.state, found.reason) == DRIFT_CHECK_SUPPLIED_BY_THE_PIPELINE
