"""The empty reading of a runtime check: the pipeline said the scanner wrote no report, so the stage keeps the empty
list, no scanner report, no time and no subject."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.change_types.iac.runtime_check import (
    EMPTY_READING_RESULT,
    IAC_RUNTIME_CHECK,
    IacRuntimeCheck,
)
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.iac.runtime_scanner_problems import runtime_scanner_problems
from iltero_schemas.models.iac.stage_files import named_scanner_documents
from iltero_schemas.models.iac.unresolved_resources import EMPTY_READING_DIGEST
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.common.scanner_reports import scanner_report_problems_of
from tests.conftest import VECTORS
from tests.iac.runtime_records import keep_events, with_events
from tests.register_order import list_register_in_order

TRACKED = "iac/tracked_run_runtime_check"
LOCAL = "iac/local_run_runtime_check"
TRACKED_EMPTY = "iac/tracked_run_runtime_check_empty_reading"
LOCAL_EMPTY = "iac/local_run_runtime_check_empty_reading"
TRACKED_EMPTY_NO_SELECTED_TYPE = "iac/tracked_run_runtime_check_empty_reading_no_selected_type"
ONE_REPORT = (
    "keeps the one report of the deployed resources it read, unless the pipeline said the scanner wrote no report"
)
NO_TIME = "names the time its report gives for its findings, unless its reading is empty"
EMPTY_RULE = "whose reading is empty lists no resolution, covers no account or region"
NO_DOCUMENT_EVALUATES_NOTHING = "whose unit was served no applied identities document evaluates no resource"
ENTRY = "the empty reading a runtime stage kept is an entry of the evidence register the Iltero CLI wrote"
# A scanners block that keeps no report and names a requirement, which the block's own model accepts.
NO_REPORT = {
    "local_exceptions": None,
    "redacted_plan": None,
    "reports": [],
    "scanner_pin_digest": None,
    "scanner_requirements": [{"any_of": ["prowler"], "source": "command_line"}],
    "scanner_requirements_declared_in": None,
}


def _document(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    return document


def _changed(name: str, **pointers: Any) -> dict[str, Any]:
    document = _document(name)
    for pointer, value in pointers.items():
        set_pointer(document, "/" + pointer.replace(".", "/"), copy.deepcopy(value))
    return document


def _refused(document: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(document)


@pytest.mark.parametrize("name", [TRACKED_EMPTY, LOCAL_EMPTY])
def test_an_empty_reading_keeps_no_scanner_report_and_names_no_time(name: str) -> None:
    car = CAR.model_validate(_document(name))
    stage = car.stages[Stage.RUNTIME]
    assert isinstance(car.change, IacRuntimeCheck)
    assert (stage.scanners, car.change.read_at) == (None, None)
    assert stage.redaction.input.digest == EMPTY_READING_DIGEST


def test_a_reading_with_findings_and_no_scanner_report_is_refused() -> None:
    _refused(_changed(LOCAL, **{"stages.runtime.scanners": None}), ONE_REPORT)


def test_an_empty_reading_with_a_scanner_report_is_refused() -> None:
    mappings = _document(TRACKED)["stages"]["runtime"]["scanners"]["scanner_check_mappings"]
    scanners = {**NO_REPORT, "scanner_check_mappings": mappings}
    # The activity's own rule on a runtime stage's scanners refuses it before the empty reading's rule is read.
    _refused(_changed(TRACKED_EMPTY, **{"stages.runtime.scanners": scanners}), "keeps exactly one scanner report")


def test_an_empty_reading_with_a_time_is_refused() -> None:
    _refused(_changed(TRACKED_EMPTY, **{"change.read_at": "2026-12-04T21:06:49.000Z"}), NO_TIME)


def test_a_reading_with_findings_and_no_time_is_refused() -> None:
    _refused(_changed(TRACKED, **{"change.read_at": None}), NO_TIME)


def test_the_time_rule_is_checked_after_the_empty_reading_rule() -> None:
    # A time after the stage observed breaks the time rule too; the empty reading's own rule is the one said.
    _refused(_changed(TRACKED_EMPTY, **{"change.read_at": "2030-01-01T00:00:00.000Z"}), NO_TIME)


def test_an_empty_reading_lists_no_resolution_and_covers_nothing() -> None:
    covered = _changed(TRACKED_EMPTY, **{"change.reading_covers": _document(TRACKED)["change"]["reading_covers"]})
    _refused(covered, EMPTY_RULE)
    listed = _changed(
        TRACKED_EMPTY,
        **{
            "change.resolutions": {"count": 1, "files": [{"digest": "sha256:" + "a" * 64, "count": 1}]},
            "stages.runtime.coverage.subjects_in_scope.value": 1,
            "coverage.subjects_in_scope.value": 1,
        },
    )
    template = next(ref for ref in listed["evidence_refs"] if ref["ref_id"].startswith("runtime/evaluations/"))
    listed["evidence_refs"].append(
        {
            **template,
            "digest": "sha256:" + "a" * 64,
            "path": f"units/{listed['unit']}/runtime/resolutions/001.json",
            "ref_id": "runtime/resolutions/001.json",
        }
    )
    list_register_in_order(listed)
    _refused(listed, EMPTY_RULE)


def _reader_problems(
    name: str, document: dict[str, Any], files: dict[str, bytes] | None = None
) -> list[tuple[str, str]]:
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert isinstance(car.change, IacRuntimeCheck)
    kept = dict(kept_files_of(name)) if files is None else files
    return runtime_scanner_problems(car, car.change, reader_kept_files(document, kept))


def _outcomes(document: dict[str, Any]) -> list[tuple[bool, str, str | None]]:
    car = CAR.model_validate(document)
    assert isinstance(car.change, IacRuntimeCheck)
    return [
        (outcome.about_a_resource, outcome.status, outcome.status_reason)
        for row in car.change.evaluations.checks
        for outcome in row.outcomes
    ]


def _kept_with_events(name: str, **pointers: Any) -> tuple[dict[str, Any], dict[str, bytes]]:
    """The sample ``name`` with the evaluation edits ``pointers`` (into its events), kept again as its files."""
    document = with_events(name)
    for pointer, value in pointers.items():
        set_pointer(document, "/" + pointer.replace(".", "/"), copy.deepcopy(value))
    return keep_events(document, dict(kept_files_of(name)))


def test_a_tracked_empty_reading_lists_each_evaluation_without_a_subject_as_its_unit_document_says() -> None:
    """The unit's document names resources of the selected type that the empty reading did not name, so the one
    evaluation could not be made; a document that names none leaves it applying to nothing."""
    assert _outcomes(_document(TRACKED_EMPTY)) == [(False, "not_evaluated", "subject_unresolved")]
    assert _outcomes(_document(TRACKED_EMPTY_NO_SELECTED_TYPE)) == [(False, "not_applicable", "no_subject_in_scope")]
    assert _reader_problems(TRACKED_EMPTY, _document(TRACKED_EMPTY)) == []
    assert _reader_problems(TRACKED_EMPTY_NO_SELECTED_TYPE, _document(TRACKED_EMPTY_NO_SELECTED_TYPE)) == []


def test_an_empty_reading_that_applies_to_nothing_beside_a_resource_its_document_names_is_listed() -> None:
    """The record alone accepts either form for a tracked run; the files tell which one the document gives."""
    nothing = {
        "events.0.evaluation.status": "not_applicable",
        "events.0.evaluation.status_reason": "no_subject_in_scope",
    }
    unseen, files = _kept_with_events(TRACKED_EMPTY, **nothing)
    assert _reader_problems(TRACKED_EMPTY, unseen, files) == [
        ("evaluations.0.evaluation", "should be not_evaluated with the reason subject_unresolved")
    ]
    unresolved = {
        "events.0.evaluation.status": "not_evaluated",
        "events.0.evaluation.status_reason": "subject_unresolved",
    }
    # The record alone refuses the other form: its stage lists no resource of a selected type its checks could not see.
    seen, _ = _kept_with_events(TRACKED_EMPTY_NO_SELECTED_TYPE, **unresolved)
    _refused(seen, "only when its stage lists a resource of a selected type its checks could not see")


def test_a_local_empty_reading_lists_evaluations_not_evaluated_without_a_subject() -> None:
    assert _outcomes(_document(LOCAL_EMPTY)) == [(False, "not_evaluated", "subject_unresolved")]
    wrong, _ = _kept_with_events(
        LOCAL_EMPTY,
        **{"events.0.evaluation.status": "not_applicable", "events.0.evaluation.status_reason": "no_subject_in_scope"},
    )
    _refused(wrong, NO_DOCUMENT_EVALUATES_NOTHING)


def test_a_local_empty_reading_is_incomplete() -> None:
    car = CAR.model_validate(_document(LOCAL_EMPTY))
    assert (car.verdict.value, car.verdict.reason) == ("incomplete", "not_evaluated")


def test_a_local_reading_with_findings_of_a_selected_category_never_takes_the_subject_less_form() -> None:
    document, files = _kept_with_events(LOCAL, **{"events.0.subject.key": None, "events.0.subject.identities": []})
    assert _reader_problems(LOCAL, document, files) == [
        (
            "stages.runtime.scanners",
            "does not list exactly one evaluation of ILT.IAC.RESOURCE.AWS.RDS.DEPLOYED_STORAGE_ENCRYPTED "
            "for each resource in its category the reading names",
        )
    ]


def test_the_empty_reading_entry_names_no_given_file_and_the_scanner_the_stage_reads() -> None:
    car = CAR.model_validate(_document(TRACKED_EMPTY))
    (entry,) = [ref for ref in car.evidence_refs if ref.digest == EMPTY_READING_DIGEST]
    assert entry.source is None and entry.collector.tool in IAC_RUNTIME_CHECK.scanner_tools


def test_an_empty_reading_entry_that_names_a_given_file_is_refused() -> None:
    document = _document(TRACKED_EMPTY)
    index = next(i for i, ref in enumerate(document["evidence_refs"]) if ref["digest"] == EMPTY_READING_DIGEST)
    document["evidence_refs"][index]["source"] = {"name": "report.ocsf.json", "digest": None}
    _refused(document, ENTRY)
    other = _document(TRACKED_EMPTY)
    other["evidence_refs"][index]["collector"]["tool"] = "checkov"
    _refused(other, ENTRY)


def test_an_empty_reading_says_so_in_the_scanner_reports_result() -> None:
    for name in (TRACKED_EMPTY, LOCAL_EMPTY):
        document = _document(name)
        car = CAR.model_validate(document)
        files = reader_kept_files(document, dict(kept_files_of(f"{name}")))
        assert dict(IAC_RUNTIME_CHECK.scanner_reports_results(car, scanner_report_problems_of(car, files))) == {
            EMPTY_READING_RESULT: None
        }


def test_an_empty_reading_sends_no_scanner_document() -> None:
    assert dict(named_scanner_documents(CAR.model_validate(_document(TRACKED_EMPTY)))) == {}
