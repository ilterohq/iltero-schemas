"""The evaluations of a runtime stage that follow from the unit's applied identities document rather than from a
scanner's result: an assertion no mapping decides, one whose target selects no resource, and a run the
tool opened."""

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
from iltero_schemas.models.common.numbered_files import NumberedFilesWriterFaultError
from iltero_schemas.models.iac.runtime_evaluations import (
    EmptyReadingEvaluationsCheck,
    ListedEvaluationsCheck,
    cloud_value,
)
from iltero_schemas.models.iac.runtime_resolution_reading import read_resolutions
from iltero_schemas.models.iac.runtime_resolutions import kept_applied
from iltero_schemas.models.iac.runtime_scanner_problems import runtime_scanner_problems
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.common.category_tables import ship_earlier
from tests.iac.runtime_records import checked_evaluations, events_of, keep_events, with_evaluations_of, with_events
from tests.iac.test_models_runtime_scanner_problems import (
    LOCAL,
    TRACKED,
    _assertion_document,
    _edited,
    _problems,
    _record,
)


def test_a_local_runtime_check_decides_no_assertion_about_a_resource() -> None:
    document = with_events(LOCAL)
    assert document["change"]["resolutions"] == {"count": 0, "files": []}
    assert document["change"]["applied_identities"] == []
    statuses = {(e["evaluation"]["status"], e["evaluation"]["status_reason"]) for e in document["events"]}
    assert statuses == {("not_evaluated", "subject_unresolved")}
    assert all(len(e["subject"]["identities"]) == 1 for e in document["events"])


def test_a_local_runtime_check_naming_a_resource_of_a_required_kind_is_incomplete() -> None:
    car = CAR.model_validate(_record(LOCAL))
    outcome = stage_outcome(car.stages[Stage.RUNTIME].coverage)
    assert (outcome.verdict.value, outcome.verdict.reason) == ("incomplete", "not_evaluated")


def test_a_local_check_with_fewer_evaluations_than_resources_the_reading_names_is_listed() -> None:
    problems = _edited(LOCAL, lambda events: events.__delitem__(slice(1, None)))
    assert problems == [
        (
            "stages.runtime.scanners",
            "does not list exactly one evaluation of ILT.IAC.RESOURCE.AWS.RDS.DEPLOYED_STORAGE_ENCRYPTED "
            "for each resource in its category the reading names",
        )
    ]


def test_the_resources_of_a_selected_type_are_the_ones_the_records_own_kinds_give(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A record written before anyone reviewed the type the assertion selects is read by that release's kinds."""
    document = _record(LOCAL)
    assert _problems(document) == []
    document["change"]["resource_categories_digest"] = ship_earlier(monkeypatch, "aws_db_instance")
    assert [what for _, what in _problems(document)] == [
        "does not list exactly one evaluation of ILT.IAC.RESOURCE.AWS.RDS.DEPLOYED_STORAGE_ENCRYPTED, without a subject"
    ]


COMPILED = events_of("iac/tracked_run_runtime_check_assertion_without_a_scanner_check")[0].provenance
UNDECIDED_ID = "ACME.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED"


EVALUATOR_UNAVAILABLE = ("not_evaluated", "evaluator_unavailable")


SUBJECT_UNRESOLVED_STATUS = ("not_evaluated", "subject_unresolved")


def _reaching_no_result(car: CAR) -> CAR:
    """``car`` with the stage counting that its evaluations reached a result for no resource."""
    stage = car.stages[Stage.RUNTIME]
    coverage = stage.coverage.model_copy(update={"subjects_evaluated": 0})
    return car.model_copy(update={"stages": {Stage.RUNTIME: stage.model_copy(update={"coverage": coverage})}})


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
    for event in events_of(TRACKED):
        moved = event.model_copy(
            update={"assertion": event.assertion.model_copy(update={"id": UNDECIDED_ID, "digest": named})}
        )
        if status is not None:
            moved = moved.model_copy(
                update={
                    "evaluation": moved.evaluation.model_copy(update={"status": status[0], "status_reason": status[1]}),
                    "provenance": moved.provenance.model_copy(
                        update={
                            "evaluator": None,
                            "scanner_checks": None,
                            "input_digest": None,
                            "compiled_digest": COMPILED.compiled_digest,
                            "compiler": COMPILED.compiler,
                        }
                    ),
                }
            )
        events.append(moved)
    car, files = with_evaluations_of(car, kept, events)
    if status is not None:
        car = _reaching_no_result(car)
    return car, dataclasses.replace(files, assertions={named: own})


def test_an_assertion_no_mapping_decides_is_not_evaluated_for_each_resource_of_its_type() -> None:
    car, files = _of_an_assertion_no_mapping_decides(EVALUATOR_UNAVAILABLE)
    assert isinstance(car.change, IacRuntimeCheck)
    assert runtime_scanner_problems(car, car.change, files) == []


def test_an_assertion_no_mapping_decides_is_never_not_applicable_beside_resources_of_its_type() -> None:
    car, files = _of_an_assertion_no_mapping_decides(EVALUATOR_UNAVAILABLE)
    assert isinstance(car.change, IacRuntimeCheck)
    first = events_of(TRACKED)[0]
    nothing = first.model_copy(
        update={
            "assertion": first.assertion.model_copy(
                update={"id": UNDECIDED_ID, "digest": car.change.evaluations.checks[0].assertion.digest}
            ),
            "evaluation": first.evaluation.model_copy(
                update={"status": "not_applicable", "status_reason": "no_subject_in_scope"}
            ),
            "subject": first.subject.model_copy(update={"identities": [], "key": None}),
            "provenance": first.provenance.model_copy(
                update={
                    "evaluator": None,
                    "scanner_checks": None,
                    "input_digest": None,
                    "compiled_digest": COMPILED.compiled_digest,
                    "compiler": COMPILED.compiler,
                }
            ),
        }
    )
    car, files = with_evaluations_of(car, files, [nothing])
    car = _reaching_no_result(car)
    assert isinstance(car.change, IacRuntimeCheck)
    problems = runtime_scanner_problems(car, car.change, files)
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
        ("evaluations.0.evaluation", wrong),
        ("evaluations.1.evaluation", wrong),
        ("evaluations.0.provenance.evaluator", unexpected),
        ("evaluations.1.provenance.evaluator", unexpected),
    ]


def test_a_runtime_evaluation_that_repeats_an_assertion_and_a_subject_cannot_be_kept() -> None:
    """A runtime stage holds one evaluation for each assertion and subject: the files refuse a repeat."""
    document = with_events(TRACKED)
    extra = copy.deepcopy(document["events"][0])
    document["events"].insert(0, extra)
    with pytest.raises(NumberedFilesWriterFaultError, match="strictly increasing order"):
        keep_events(document, dict(kept_files_of(TRACKED)))


def test_an_evaluation_missing_from_every_file_and_from_the_rows_is_found_from_the_report() -> None:
    """The writer left a resource out everywhere, and its rows, listed evaluations and counts are the ones of the files
    it wrote: only the report the stage kept says the resource was there."""
    document = _record(TRACKED)
    kept = reader_kept_files(document, dict(kept_files_of(TRACKED)))
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    events = events_of(TRACKED)
    assert len(events) == 2
    car, files = with_evaluations_of(car, kept, events[:1])
    stage = car.stages[Stage.RUNTIME]
    coverage = stage.coverage.model_copy(update={"subjects_evaluated": 1})
    car = car.model_copy(update={"stages": {Stage.RUNTIME: stage.model_copy(update={"coverage": coverage})}})
    assert isinstance(car.change, IacRuntimeCheck)
    assert runtime_scanner_problems(car, car.change, files) == [
        ("stages.runtime.scanners", "keeps a prowler report that gives an evaluation the record lacks")
    ]


def test_the_same_record_with_every_evaluation_gives_no_problem() -> None:
    document = _record(TRACKED)
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert isinstance(car.change, IacRuntimeCheck)
    files = reader_kept_files(document, dict(kept_files_of(TRACKED)))
    assert runtime_scanner_problems(car, car.change, files) == []


def test_the_check_of_the_evaluations_of_a_resource_lists_a_missing_one_only_when_every_evaluation_was_given() -> None:
    document = _record(TRACKED)
    kept = reader_kept_files(document, dict(kept_files_of(TRACKED)))
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    events = events_of(TRACKED)
    car, files = with_evaluations_of(car, kept, events[:1])
    stage = car.stages[Stage.RUNTIME]
    coverage = stage.coverage.model_copy(update={"subjects_evaluated": 1})
    car = car.model_copy(update={"stages": {Stage.RUNTIME: stage.model_copy(update={"coverage": coverage})}})
    assert isinstance(car.change, IacRuntimeCheck)
    lacking = ("stages.runtime.scanners", "keeps a prowler report that gives an evaluation the record lacks")
    assert lacking in runtime_scanner_problems(car, car.change, files)
    without_files = dataclasses.replace(files, evaluation_files={})
    problems = runtime_scanner_problems(car, car.change, without_files)
    assert lacking not in problems
    assert [where for where, _ in problems] == ["change.evaluations.files.0"]


def test_the_check_of_a_listed_evaluation_lists_a_missing_one_only_when_every_evaluation_was_given() -> None:
    event = events_of("iac/local_run_runtime_check")[0]
    statuses = (("not_evaluated", "subject_unresolved"),)
    check = ListedEvaluationsCheck("ID", {cloud_value(event): statuses}, "where", " for each resource")
    not_one_each = ("where", "does not list exactly one evaluation of ID for each resource")
    assert check.problems(all_seen=False) == []
    assert check.problems(all_seen=True) == [not_one_each]
    check.see(0, event)
    assert check.problems(all_seen=True) == []
    # An evaluation too many is proved by the evaluations given, so it is listed whatever is not given.
    check.see(1, event)
    assert check.problems(all_seen=False) == [not_one_each]


def test_the_check_of_an_empty_reading_lists_nothing_for_an_evaluation_file_not_given() -> None:
    document = _record(TRACKED)
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert isinstance(car.change, IacRuntimeCheck)
    files = dataclasses.replace(reader_kept_files(document, dict(kept_files_of(TRACKED))), evaluation_files={})
    resolved = read_resolutions(car, car.change, files)
    check = EmptyReadingEvaluationsCheck(
        car, car.change, files, kept_applied(car, car.change, files), resolved.resources
    )
    checked = checked_evaluations(car, car.change, files, check)
    assert checked.files_read == "some_not_given"
    assert check.problems(all_seen=False) == []
