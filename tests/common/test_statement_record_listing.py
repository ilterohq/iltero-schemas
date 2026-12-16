"""Tests of which entry of a run statement's gaps lists a record, and what the comparison notes beside it."""

from __future__ import annotations

import copy
from typing import Any

from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.models.common.run_statement_gaps import RecordNotChecked, RefusedUpload
from iltero_schemas.statement.record_listing import Place, gap_listing, is_at, own_place, refusal_listing
from iltero_schemas.vectors.vector_accepted_records import CONTRACT_VERSION
from iltero_schemas.verifier.statement_results import policy_results_refusal, refusal_detail
from tests.statements import compare_with_statement, record_of, statement_document, statement_parts


def _not_checked(stage: str, digest: str, reason: str = "check_did_not_finish") -> dict[str, Any]:
    return {"unit": "root", "stage": stage, "digest": digest, "reason": reason}


def _refused(stage: str, digest: str, reason: str = "record_not_accepted") -> dict[str, Any]:
    return {"unit": "root", "stage": stage, "digest": digest, "reason": reason, "contract_version": CONTRACT_VERSION}


def _no_record_accepted(predicate: dict[str, Any]) -> None:
    for stage in predicate["units"][0]["stages"]:
        stage["accepted_records"] = []
    expected = predicate["settings"]["expected_stages"]
    predicate["gaps"]["stages_never_accepted"] = [{"unit": "root", "stage": stage} for stage in expected]


def _statement(not_checked: list[dict[str, Any]], refused: list[dict[str, Any]]) -> tuple[RunStatement, str]:
    """The deployed record's statement with no record accepted and these gaps, and the record's digest."""
    car, record_digest = record_of()
    subjects, predicate = copy.deepcopy(statement_parts())
    subjects.pop()
    _no_record_accepted(predicate)
    predicate["gaps"].update(records_not_checked=not_checked, refused_records=refused)
    return RunStatement.model_validate(statement_document(subjects, predicate)), record_digest


def test_the_own_place_of_a_record_is_its_unit_and_latest_stage() -> None:
    car, _ = record_of()
    statement = RunStatement.model_validate(statement_document(*copy.deepcopy(statement_parts())))
    assert own_place(car, statement) == Place("root", "post_deploy", tokens_name_no_unit=False)


def test_the_own_place_of_a_record_whose_unit_the_run_does_not_hold_names_no_unit() -> None:
    car, _ = record_of()
    statement = RunStatement.model_validate(statement_document(*copy.deepcopy(statement_parts())))
    assert own_place(car.model_copy(update={"unit": "network"}), statement) == Place(None, "post_deploy", False)


def test_a_record_with_no_stage_has_no_own_stage_so_no_entry_is_at_its_place() -> None:
    car, _ = record_of()
    statement = RunStatement.model_validate(statement_document(*copy.deepcopy(statement_parts())))
    place = own_place(car.model_copy(update={"stages": {}}), statement)
    assert place == Place("root", None, False)
    entry = RecordNotChecked(unit="root", stage="plan", digest="sha256:" + "0" * 64, reason="check_did_not_finish")
    assert not is_at(place, entry)


def test_an_entry_that_names_no_unit_is_at_every_unit_of_its_stage_when_the_tokens_name_no_unit() -> None:
    upload = RefusedUpload(unit=None, stage="post_deploy", digest="sha256:" + "0" * 64, reason="too_large")
    assert is_at(Place("root", "post_deploy", True), upload)
    assert is_at(Place(None, "post_deploy", True), upload)
    assert not is_at(Place("root", "plan", True), upload)
    assert not is_at(Place("root", "post_deploy", True), upload.model_copy(update={"unit": "network"}))


def test_an_entry_that_names_no_unit_is_at_no_named_unit_when_the_tokens_name_one() -> None:
    upload = RefusedUpload(unit=None, stage="post_deploy", digest="sha256:" + "0" * 64, reason="too_large")
    assert not is_at(Place("root", "post_deploy", False), upload)
    assert is_at(Place(None, "post_deploy", False), upload)


def test_the_policy_results_follow_only_the_refusal_that_lists_the_record() -> None:
    car, record_digest = record_of()
    subjects, predicate = copy.deepcopy(statement_parts())
    subjects.pop()
    _no_record_accepted(predicate)
    upload = {"unit": "root", "stage": "post_deploy", "digest": record_digest, "reason": "too_large"}
    predicate["gaps"].update(
        refused_uploads=[upload],
        refused_records=[_refused("plan", record_digest, "policy_results_differ_from_the_server")],
    )
    statement = RunStatement.model_validate(statement_document(subjects, predicate))
    refusal = refusal_listing(car, record_digest, statement)
    assert isinstance(refusal, RefusedUpload)
    assert policy_results_refusal(refusal) is None


def test_the_not_checked_reason_given_is_that_of_the_entry_at_the_records_own_place() -> None:
    _, record_digest = record_of()

    def edit(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        subjects.pop()
        _no_record_accepted(predicate)
        predicate["gaps"]["records_not_checked"] = [
            _not_checked("plan", record_digest),
            _not_checked("post_deploy", record_digest, "run_ended_before_check"),
        ]

    found = compare_with_statement(edit)
    assert found.listed_as == "not_checked"
    assert [d.problem for d in found.differences] == [
        "the run statement lists this record as received but not checked: the run ended before it was checked"
    ]
    assert [(n.reason, n.problem) for n in found.notes] == [
        (
            "record_also_listed_elsewhere",
            "the run statement also lists these bytes as not checked at the plan stage of the unit root: its check "
            "did not finish",
        )
    ]


def test_the_refusal_named_is_the_one_at_the_records_own_place() -> None:
    _, record_digest = record_of()
    statement, _ = _statement(
        [], [_refused("plan", record_digest), _refused("post_deploy", record_digest, "evaluation_input_does_not_hold")]
    )
    car, _ = record_of()
    refusal = refusal_listing(car, record_digest, statement)
    assert refusal is not None and refusal.stage == "post_deploy"
    assert refusal_detail(refusal) == (
        "the run statement lists this record among the records the server read and refused, at the post_deploy "
        "stage, for evaluation_input_does_not_hold"
    )


def test_no_refusal_is_named_for_a_record_listed_as_not_checked_where_it_was_sent() -> None:
    car, record_digest = record_of()
    statement, _ = _statement([_not_checked("post_deploy", record_digest)], [_refused("plan", record_digest)])
    listed = gap_listing(car, record_digest, statement)
    assert listed is not None and listed[0] == "not_checked"
    assert refusal_listing(car, record_digest, statement) is None
