"""The evaluations of a runtime stage that follow from the unit's applied identities document rather than from a
scanner's result: an assertion no mapping decides, one whose target selects no resource, a rule written by hand, and a
run the tool opened."""

from __future__ import annotations

import copy
import dataclasses

import pytest

from iltero_schemas.canonical import digest_of
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.coverage import stage_outcome
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.iac.runtime_scanner_problems import runtime_scanner_problems
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.iac.test_models_runtime_scanner_problems import LOCAL, TRACKED, _assertion_document, _problems, _record


def test_a_local_runtime_check_decides_no_assertion_about_a_resource() -> None:
    document = _record(LOCAL)
    assert document["change"]["resolutions"] == [] and document["change"]["applied_identities"] == []
    statuses = {(e["evaluation"]["status"], e["evaluation"]["status_reason"]) for e in document["events"]}
    assert statuses == {("not_evaluated", "subject_unresolved")}
    assert all(len(e["subject"]["identities"]) == 1 for e in document["events"])


def test_a_local_runtime_check_naming_a_resource_of_a_required_kind_is_incomplete() -> None:
    car = CAR.model_validate(_record(LOCAL))
    outcome = stage_outcome(car.stages[Stage.RUNTIME].coverage)
    assert (outcome.verdict.value, outcome.verdict.reason) == ("incomplete", "not_evaluated")


def test_a_local_check_with_fewer_evaluations_than_resources_the_reading_names_is_listed() -> None:
    document = _record(LOCAL)
    document["events"] = [document["events"][0]]
    problems = _problems(document)
    assert problems == [
        (
            "stages.runtime.scanners",
            "does not list exactly one evaluation of ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED "
            "for each resource of its kind the reading names",
        )
    ]


UNDECIDED_ID = "ACME.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED"


EVALUATOR_UNAVAILABLE = ("not_evaluated", "evaluator_unavailable")


SUBJECT_UNRESOLVED_STATUS = ("not_evaluated", "subject_unresolved")


def _of_an_assertion_no_mapping_decides(
    status: tuple[str, str] | None,
) -> tuple[CAR, KeptFiles]:
    """The tracked record with its two evaluations moved to an assertion the kept mapping has no entry for, and the
    files that hold that assertion. ``status`` is what the evaluations give each resource without a scanner, or None to
    give them the scanner's own results."""
    document = _record(TRACKED)
    kept = reader_kept_files(document, dict(kept_files_of(TRACKED)))
    own = _assertion_document(["plan", "runtime"])
    own["metadata"]["id"] = UNDECIDED_ID
    named = digest_of(own)
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    events = []
    for event in car.events:
        moved = event.model_copy(
            update={"assertion": event.assertion.model_copy(update={"id": UNDECIDED_ID, "digest": named})}
        )
        if status is not None:
            moved = moved.model_copy(
                update={
                    "evaluation": moved.evaluation.model_copy(update={"status": status[0], "status_reason": status[1]}),
                    "provenance": moved.provenance.model_copy(
                        update={"evaluator": None, "scanner_checks": None, "input_digest": None}
                    ),
                }
            )
        events.append(moved)
    return car.model_copy(update={"events": events}), dataclasses.replace(kept, assertions={named: own})


def test_an_assertion_no_mapping_decides_is_not_evaluated_for_each_resource_of_its_type() -> None:
    car, files = _of_an_assertion_no_mapping_decides(EVALUATOR_UNAVAILABLE)
    assert isinstance(car.change, IacRuntimeCheck)
    assert runtime_scanner_problems(car, car.change, files) == []


def test_an_assertion_no_mapping_decides_is_never_not_applicable_beside_resources_of_its_type() -> None:
    car, files = _of_an_assertion_no_mapping_decides(EVALUATOR_UNAVAILABLE)
    assert isinstance(car.change, IacRuntimeCheck)
    nothing = car.events[0].model_copy(
        update={
            "evaluation": car.events[0].evaluation.model_copy(
                update={"status": "not_applicable", "status_reason": "no_subject_in_scope"}
            ),
            "subject": car.events[0].subject.model_copy(update={"identities": [], "key": None}),
        }
    )
    problems = runtime_scanner_problems(car.model_copy(update={"events": [nothing]}), car.change, files)
    assert problems == [
        (
            "stages.runtime.scanners",
            f"does not list exactly one evaluation of {UNDECIDED_ID} for each resource of the unit its target selects",
        )
    ]


def test_an_assertion_no_mapping_decides_gives_no_pass_or_fail_from_a_scanner() -> None:
    car, files = _of_an_assertion_no_mapping_decides(None)
    assert isinstance(car.change, IacRuntimeCheck)
    wrong = "should be not_evaluated with the reason evaluator_unavailable"
    unexpected = "names an evaluator, although no scanner check mapping decides the assertion"
    assert runtime_scanner_problems(car, car.change, files) == [
        ("events.0.evaluation", wrong),
        ("events.1.evaluation", wrong),
        ("events.0.provenance.evaluator", unexpected),
        ("events.1.provenance.evaluator", unexpected),
    ]


def test_a_runtime_evaluation_that_names_no_scanner_and_that_no_check_gives_is_listed() -> None:
    document = _record(TRACKED)
    extra = copy.deepcopy(document["events"][0])
    extra["provenance"].update(evaluator=None, scanner_checks=None, input_digest=None)
    extra["evaluation"].update(status="not_evaluated", status_reason="evaluator_unavailable")
    document["events"].append(extra)
    problems = _problems(document)
    assert problems == [
        (f"events.{len(document['events']) - 1}.evaluation", "is not an evaluation the kept files give")
    ]


def _hand_written(name: str) -> tuple[CAR, KeptFiles]:
    """The record of ``name`` with every runtime evaluation moved to a rule written by hand in Rego, whose policy entry
    the files hold and selects the resource types of the starter assertion."""
    document = _record(name)
    kept = reader_kept_files(document, dict(kept_files_of(name)))
    entry = {
        "title": "Storage encryption is on",
        "assertion": {"id": UNDECIDED_ID, "version": "1.0.0"},
        "stage": "runtime",
        "target": {
            "kind": "resource",
            "resources": [{"tool": "terraform", "provider": "aws", "resource_types": ["aws_db_instance"]}],
        },
        "file": "storage.rego",
    }
    named = digest_of(entry)
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    events = [
        event.model_copy(
            update={
                "assertion": event.assertion.model_copy(update={"id": UNDECIDED_ID, "digest": named}),
                "provenance": event.provenance.model_copy(update={"assertion_source": "custom_rego"}),
            }
        )
        for event in car.events
    ]
    return car.model_copy(update={"events": events}), dataclasses.replace(kept, assertions={named: entry})


@pytest.mark.parametrize("name", [LOCAL, "iac/local_run_runtime_check_empty_reading"])
def test_a_rule_written_by_hand_is_checked_against_the_target_its_policy_entry_gives(name: str) -> None:
    car, files = _hand_written(name)
    assert isinstance(car.change, IacRuntimeCheck)
    assert runtime_scanner_problems(car, car.change, files) == []
