"""The rows of a runtime check's record stand for its events: what each reader of a record's events does with them."""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.change_types import IacRuntimeCheck
from iltero_schemas.change_types.common.kept_assertion_applicability import kept_assertion_applicability_problems
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.evaluation_batches import evaluation_counts
from iltero_schemas.models.common.event_reasons import NO_EVALUATOR_REASONS
from iltero_schemas.models.common.kept_bundles import served_bundle_results
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.iac.runtime_check_rows import RuntimeCheckRow, RuntimeOutcome
from iltero_schemas.models.iac.runtime_evaluation_files import evaluation_file_path
from iltero_schemas.models.iac.stage_assertions import stage_targets
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.common.test_kept_files_vectors import VECTOR_SIGNING_KEYS
from tests.conftest import VECTORS
from tests.register_order import list_register_in_order
from tests.server_runs import verify_es256

TRACKED = "iac/tracked_run_runtime_check"
LOCAL = "iac/local_run_runtime_check"
NOT_A_RUNTIME_CHECK = "iac/tracked_run"


def _document(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    return document


def _read(name: str, document: dict[str, Any] | None = None) -> tuple[CAR, IacRuntimeCheck, KeptFiles]:
    given = _document(name) if document is None else document
    car = CAR.model_validate(given, context={SKIP_INTEGRITY_CHECKS: True})
    assert isinstance(car.change, IacRuntimeCheck)
    return car, car.change, reader_kept_files(given, kept_files_of(name))


def test_each_check_row_is_checked_against_the_kept_assertion_files() -> None:
    car, _, files = _read(TRACKED)
    assert kept_assertion_applicability_problems(car, files) == []
    problems = kept_assertion_applicability_problems(car, replace(files, assertions={}))
    assert [where for where, _ in problems] == ["change.evaluations.checks.0.assertion"]


def test_the_evaluation_counts_of_a_runtime_check_are_those_of_its_rows() -> None:
    car, change, _ = _read(TRACKED)
    by_scanner = sum(
        outcome.count
        for row in change.evaluations.checks
        for outcome in row.outcomes
        if outcome.status_reason not in NO_EVALUATOR_REASONS
    )
    total, decided_again, from_scanners, other = evaluation_counts(car)
    assert (total, decided_again) == (change.evaluations.count, 0)
    assert (from_scanners, other) == (by_scanner, change.evaluations.count - by_scanner)


def test_a_row_whose_assertion_the_served_bundle_does_not_list_is_refused() -> None:
    car, _, files = _read(TRACKED)
    results = served_bundle_results(car, files.served_bundles, VECTOR_SIGNING_KEYS, verify_es256)
    assert results.problems == []
    row = car.change.evaluations.checks[0]  # type: ignore[union-attr]
    row = row.model_copy(
        update={"assertion": row.assertion.model_copy(update={"id": "ILT.IAC.RESOURCE.AWS.RDS.NOT_LISTED"})}
    )
    evaluations = car.change.evaluations.model_copy(  # type: ignore[union-attr]
        update={"checks": [row, *car.change.evaluations.checks[1:]]}  # type: ignore[union-attr]
    )
    changed = car.model_copy(update={"change": car.change.model_copy(update={"evaluations": evaluations})})
    same_files = files
    problems = served_bundle_results(changed, same_files.served_bundles, VECTOR_SIGNING_KEYS, verify_es256).problems
    assert [where for where, _ in problems] == ["change.evaluations.checks.0.assertion.id"]


def test_a_row_of_a_run_the_server_opened_names_its_bundle_as_the_source_of_its_assertion() -> None:
    document = _document(TRACKED)
    document["change"]["evaluations"]["checks"][0]["assertion_source"] = "contract_starter"
    with pytest.raises(ValidationError, match="evaluates only assertions from the server's bundle"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_a_row_a_scanner_decided_names_the_mapping_its_assertion_may_come_from() -> None:
    document = _document(TRACKED)
    document["change"]["evaluations"]["checks"][0]["assertion_source"] = "local"
    with pytest.raises(ValidationError, match="comes from a scanner checks entry in the project's own mapping"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_the_targets_of_a_runtime_stage_are_those_of_its_rows() -> None:
    car, change, files = _read(TRACKED)
    targets, missing = stage_targets(car, Stage.RUNTIME, files)
    assert (len(targets), missing) == (len(change.evaluations.checks), [])


def test_a_register_that_lacks_a_file_the_body_lists_is_refused() -> None:
    document = _document(TRACKED)
    document["evidence_refs"] = [
        ref for ref in document["evidence_refs"] if ref["ref_id"] != "runtime/evaluations/001.json"
    ]
    with pytest.raises(ValidationError, match="the same files, each by name and digest"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_a_register_that_holds_a_file_the_body_does_not_list_is_refused() -> None:
    document = _document(TRACKED)
    first = next(ref for ref in document["evidence_refs"] if ref["ref_id"] == "runtime/evaluations/001.json")
    second = {**copy.deepcopy(first), "ref_id": "runtime/evaluations/002.json"}
    document["evidence_refs"].append({**second, "path": evaluation_file_path(document["unit"], 2)})
    list_register_in_order(document)
    with pytest.raises(ValidationError, match="the same files, each by name and digest"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_a_runtime_record_lists_no_events_and_its_stages_name_no_events_file() -> None:
    assert _document(LOCAL)["events"] is None
    assert _document(LOCAL)["stages"]["runtime"]["events"] is None
    with_events = _document(LOCAL)
    with_events["events"] = []
    with pytest.raises(ValidationError, match="lists no events"):
        CAR.model_validate(with_events, context={SKIP_INTEGRITY_CHECKS: True})
    with_file = _document(LOCAL)
    with_file["stages"]["runtime"]["events"] = _document(NOT_A_RUNTIME_CHECK)["stages"]["plan"]["events"]
    with pytest.raises(ValidationError, match="lists no events"):
        CAR.model_validate(with_file, context={SKIP_INTEGRITY_CHECKS: True})


def test_a_record_that_is_not_a_runtime_checks_lists_its_events() -> None:
    document = _document(NOT_A_RUNTIME_CHECK)
    document["events"] = None
    with pytest.raises(ValidationError, match="lists its events"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    other = _document(NOT_A_RUNTIME_CHECK)
    other["stages"]["plan"]["events"] = None
    with pytest.raises(ValidationError, match="lists its events"):
        CAR.model_validate(other, context={SKIP_INTEGRITY_CHECKS: True})


def test_a_pass_or_a_fail_is_about_a_resource() -> None:
    with pytest.raises(ValidationError, match="a pass or a fail is about a resource"):
        RuntimeOutcome(about_a_resource=False, count=1, status="pass", status_reason=None)


def test_a_row_naming_a_scanner_has_no_outcome_no_evaluator_ran_for() -> None:
    row = json.loads((VECTORS / "records" / f"{TRACKED}.json").read_text(encoding="utf-8"))["change"]["evaluations"][
        "checks"
    ][0]
    row["outcomes"].append(
        {"about_a_resource": False, "count": 1, "status": "not_evaluated", "status_reason": "subject_unresolved"}
    )
    row["outcomes"].sort(key=lambda each: (each["status"], each["status_reason"] or "", each["about_a_resource"]))
    with pytest.raises(ValidationError, match="a check a scanner decided has no evaluation that no evaluator ran for"):
        RuntimeCheckRow.model_validate(row)
