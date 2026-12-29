"""Why a server refuses a record whose scanner results it could not count: one reason for each record, the first that
applies, and only for the activities, stages and reasons of ``SCANNER_RESULTS_REFUSAL_PLACES``. What an
accepted record says of the counting of its scanner results."""

from __future__ import annotations

import copy
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.common.accepted_record import ScannerResultsCounted
from iltero_schemas.models.common.evaluation_batches import scanner_results_when_counted
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.models.common.scanner_reports_order import SCANNER_REPORTS_RESULT_ORDER
from iltero_schemas.models.common.scanner_results_refusals import SCANNER_RESULTS_REFUSAL_PLACES
from iltero_schemas.models.common.verification_results import PROPERTY_RESULTS
from iltero_schemas.statement.reasons import (
    KEPT_FILE_DIFFERS_FROM_THE_RECORD,
    KEPT_FILE_HOLDS_A_HIDDEN_VALUE,
    KEPT_FILE_MISSING_OR_UNREADABLE,
    NO_KEPT_FILES_FOR_SCANNER_RESULTS,
    SCANNER_RESULTS_DIFFER_FROM_THE_SERVER,
    SCANNER_RESULTS_REFUSAL_ORDER,
    SCANNER_RESULTS_REFUSALS,
    SERVED_EXCEPTIONS_DIFFER_FROM_THE_SERVER,
    SERVER_COULD_NOT_CHECK_KEPT_FILES,
    first_scanner_results_refusal,
)
from iltero_schemas.vectors.vector_accepted_records import CONTRACT_VERSION
from iltero_schemas.vectors.vector_reports import REPORT_VECTORS, vector_report
from tests.server_runs import verify_es256
from tests.statements import DEPLOYED, record_of, statement_document, statement_parts

IMAGE_BUILD = "image/tracked_run_build.json"
IMAGE_DEPLOY = "image/tracked_run_deploy_rolled_out.json"
EXTERNAL_SCAN = "image/tracked_run_external_scan.json"
SCANNED_RECORD = "iac/tracked_run_scanned_with_the_served_mapping.json"
OTHER = "sha256:" + "0" * 63 + "1"
SCANNED = "iac/statement_listing_the_scanned_record_as_refused_for_"


def _refusal(reason: str, stage: str = "plan", unit: str | None = "root") -> dict[str, Any]:
    return {"unit": unit, "stage": stage, "digest": OTHER, "reason": reason, "contract_version": CONTRACT_VERSION}


def test_the_order_of_the_reasons_is_the_order_the_server_checks_them_in() -> None:
    assert SCANNER_RESULTS_REFUSAL_ORDER == (
        NO_KEPT_FILES_FOR_SCANNER_RESULTS,
        KEPT_FILE_HOLDS_A_HIDDEN_VALUE,
        KEPT_FILE_DIFFERS_FROM_THE_RECORD,
        KEPT_FILE_MISSING_OR_UNREADABLE,
        SERVER_COULD_NOT_CHECK_KEPT_FILES,
        SCANNER_RESULTS_DIFFER_FROM_THE_SERVER,
        SERVED_EXCEPTIONS_DIFFER_FROM_THE_SERVER,
    )
    assert set(SCANNER_RESULTS_REFUSAL_ORDER) == SCANNER_RESULTS_REFUSALS


def test_a_record_is_refused_for_the_first_reason_that_applies_to_it() -> None:
    assert first_scanner_results_refusal(set(SCANNER_RESULTS_REFUSALS)) == NO_KEPT_FILES_FOR_SCANNER_RESULTS
    both = {SERVED_EXCEPTIONS_DIFFER_FROM_THE_SERVER, SCANNER_RESULTS_DIFFER_FROM_THE_SERVER}
    assert first_scanner_results_refusal(both) == SCANNER_RESULTS_DIFFER_FROM_THE_SERVER
    later = {KEPT_FILE_HOLDS_A_HIDDEN_VALUE, SERVED_EXCEPTIONS_DIFFER_FROM_THE_SERVER}
    assert first_scanner_results_refusal(later) == KEPT_FILE_HOLDS_A_HIDDEN_VALUE


def test_a_reason_that_is_not_a_scanner_results_refusal_or_none_at_all_is_refused() -> None:
    with pytest.raises(ValueError, match="not_a_reason is not a reason for refusing a record whose scanner results"):
        first_scanner_results_refusal({"not_a_reason"})
    with pytest.raises(ValueError, match="no reason applies to the record, so it is not refused for its scanner"):
        first_scanner_results_refusal(set())


def test_the_scanner_reports_property_may_fail_with_each_refusal() -> None:
    assert {("failed", reason) for reason in SCANNER_RESULTS_REFUSALS} <= PROPERTY_RESULTS["scanner_reports"]
    assert not {("failed", reason) for reason in SCANNER_RESULTS_REFUSALS} & set(SCANNER_REPORTS_RESULT_ORDER)


@pytest.mark.parametrize("reason", sorted(SCANNER_RESULTS_REFUSALS))
def test_a_record_the_statement_lists_as_refused_fails_its_scanner_reports_with_the_reason(reason: str) -> None:
    report = vector_report(
        "iac",
        {"every_accepted_record_required": False, "record": {"run_statement_case": f"{SCANNED}{reason}"}},
        verify_es256,
    )
    held = report.properties.scanner_reports
    assert (held.state, held.reason) == ("failed", reason)
    assert report.trust_level.reason == "refused_by_server"
    assert held.detail is not None and held.detail.endswith(f"for {reason}")


def _read(name: str, edit: Any) -> RunStatement:
    subjects, predicate = statement_parts(name)
    predicate = copy.deepcopy(predicate)
    edit(predicate)
    return RunStatement.model_validate(statement_document(subjects, predicate))


def _refused(reason: str, stage: str = "plan", unit: str | None = "root") -> Any:
    return lambda predicate: predicate["gaps"].update(refused_records=[_refusal(reason, stage, unit)])


def _image_refusal(activity: str, reason: str) -> dict[str, Any]:
    name = f"image/statement_listing_the_{activity}_record_as_refused_for_{reason}"
    return {"every_accepted_record_required": False, "record": {"run_statement_case": name}}


def test_the_places_name_one_stage_and_the_reasons_of_each_activity_whose_kept_files_the_server_checks() -> None:
    assert SCANNER_RESULTS_REFUSAL_PLACES == {
        "iac_change": ("plan", SCANNER_RESULTS_REFUSALS),
        "image_build": (
            "plan",
            {KEPT_FILE_DIFFERS_FROM_THE_RECORD, KEPT_FILE_HOLDS_A_HIDDEN_VALUE, KEPT_FILE_MISSING_OR_UNREADABLE},
        ),
        "image_deploy": ("pre_deploy", {SERVER_COULD_NOT_CHECK_KEPT_FILES}),
    }


@pytest.mark.parametrize(
    ("activity", "reason"),
    [
        (activity, reason)
        for activity in ("image_build", "image_deploy")
        for reason in sorted(SCANNER_RESULTS_REFUSAL_PLACES[activity][1])
    ],
)
def test_an_image_record_the_statement_lists_as_refused_fails_its_scanner_reports_with_the_reason(
    activity: str, reason: str
) -> None:
    report = vector_report("image", _image_refusal(activity, reason), verify_es256)
    held = report.properties.scanner_reports
    assert (held.state, held.reason) == ("failed", reason)
    assert report.trust_level.reason == "refused_by_server"


@pytest.mark.parametrize(
    ("name", "stage"),
    [(IMAGE_BUILD, "plan"), (IMAGE_DEPLOY, "pre_deploy")],
    ids=["build", "deploy"],
)
def test_an_image_run_refuses_a_record_for_no_other_reason_of_its_kept_files(name: str, stage: str) -> None:
    activity = statement_parts(name)[1]["run"]["activity"]
    for reason in SCANNER_RESULTS_REFUSALS - SCANNER_RESULTS_REFUSAL_PLACES[activity][1]:
        with pytest.raises(ValidationError, match=f"never refused for the reason {reason}"):
            _read(name, _refused(reason, stage, unit=None))


def test_an_external_scan_run_never_refuses_a_record_for_its_kept_files() -> None:
    with pytest.raises(ValidationError, match="never refused for its scanner results"):
        _read(EXTERNAL_SCAN, _refused(KEPT_FILE_MISSING_OR_UNREADABLE, unit=None))


def test_an_iac_change_run_refuses_a_record_for_its_scanner_results_at_the_plan_stage() -> None:
    statement = _read(DEPLOYED, _refused(SCANNER_RESULTS_DIFFER_FROM_THE_SERVER))
    assert statement.predicate.gaps.refused_records[0].reason == SCANNER_RESULTS_DIFFER_FROM_THE_SERVER


@pytest.mark.parametrize("stage", ["pre_deploy", "post_deploy", "post_verify", "runtime"])
def test_a_record_of_an_iac_change_is_refused_for_its_scanner_results_at_no_stage_but_plan(stage: str) -> None:
    with pytest.raises(ValidationError, match="at the plan stage only"):
        _read(DEPLOYED, _refused(SCANNER_RESULTS_DIFFER_FROM_THE_SERVER, stage))


def test_an_upload_the_server_refused_before_reading_it_is_never_refused_for_its_scanner_results() -> None:
    upload = {
        key: value for key, value in _refusal(KEPT_FILE_HOLDS_A_HIDDEN_VALUE).items() if key != "contract_version"
    }
    with pytest.raises(ValidationError, match="never refused for its scanner results"):
        _read(DEPLOYED, lambda predicate: predicate["gaps"].update(refused_uploads=[upload]))


def _every_accepted_record_says(value: str) -> Any:
    def edit(predicate: dict[str, Any]) -> None:
        for unit in predicate["units"]:
            for stage in unit["stages"]:
                for accepted in stage["accepted_records"]:
                    accepted["scanner_results_counted"] = value

    return edit


@pytest.mark.parametrize(
    ("name", "value"),
    [
        (DEPLOYED, "no_scanner_results"),
        (SCANNED_RECORD, "counted"),
        (IMAGE_BUILD, "not_counted_for_this_activity"),
    ],
)
def test_the_statement_of_each_kind_of_record_says_how_the_server_counted_its_scanner_results(
    name: str, value: str
) -> None:
    statement = _read(name, lambda _predicate: None)
    entries = {
        accepted.scanner_results_counted
        for unit in statement.predicate.units
        for stage in unit.stages
        for accepted in stage.accepted_records
        if accepted.counts
    }
    assert value in entries


@pytest.mark.parametrize(
    ("name", "value"),
    [(DEPLOYED, "not_counted_for_this_activity"), (IMAGE_BUILD, "counted"), (IMAGE_BUILD, "no_scanner_results")],
)
def test_a_record_says_the_server_counted_its_scanner_results_exactly_when_the_run_is_an_iac_change(
    name: str, value: ScannerResultsCounted
) -> None:
    with pytest.raises(ValidationError, match="says the server counted its scanner results exactly when"):
        _read(name, _every_accepted_record_says(value))


def test_the_value_of_a_record_follows_its_activity_and_its_scanner_events() -> None:
    assert scanner_results_when_counted(record_of(SCANNED_RECORD)[0]) == "counted"
    assert scanner_results_when_counted(record_of(DEPLOYED)[0]) == "no_scanner_results"
    assert scanner_results_when_counted(record_of(IMAGE_BUILD)[0]) == "not_counted_for_this_activity"


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("iac/verification_report_tracked_run_scanned_with_its_run_statement.json", "counted"),
        ("iac/verification_report_tracked_run_with_its_run_statement.json", "no_scanner_results"),
        ("image/verification_report_tracked_run_build_with_its_run_statement.json", "not_counted_for_this_activity"),
    ],
)
def test_the_report_gives_what_the_statement_says_of_the_counting_of_the_records_scanner_results(
    path: str, value: str
) -> None:
    report = vector_report(path.partition("/")[0], REPORT_VECTORS[path], verify_es256)
    assert report.run_statement is not None and report.run_statement.scanner_results_counted == value
    assert report.properties.scanner_reports.reason != "scanner_results_entry_does_not_match_the_record"


def test_a_scanned_record_that_states_a_pin_the_statement_holds_still_reports_how_its_results_were_counted() -> None:
    path = "iac/verification_report_tracked_run_scanned_with_its_run_statement.json"
    report = vector_report("iac", REPORT_VECTORS[path], verify_es256)
    assert (report.properties.scanner_reports.state, report.properties.scanner_reports.reason) == (
        "claimed_by_record",
        "ran_by_iltero_cli",
    )
    assert report.run_statement is not None and report.run_statement.scanner_results_counted == "counted"


def test_a_statement_that_counts_otherwise_than_the_record_holds_gives_its_own_scanner_reports_reason() -> None:
    path = "iac/verification_report_run_statement_counting_scanner_results_of_a_record_that_holds_none.json"
    report = vector_report("iac", REPORT_VECTORS[path], verify_es256)
    held = report.properties.scanner_reports
    assert (held.state, held.reason) == ("claimed_by_record", "scanner_results_entry_does_not_match_the_record")
    assert report.run_statement is not None and report.run_statement.scanner_results_counted == "counted"


def test_a_report_of_a_statement_that_does_not_verify_says_nothing_of_the_counting() -> None:
    report = vector_report(
        "iac",
        {
            "every_accepted_record_required": False,
            "record": {"run_statement_case": "iac/statement_signed_with_a_revoked_key"},
        },
        verify_es256,
    )
    assert report.run_statement is not None and report.run_statement.scanner_results_counted is None
