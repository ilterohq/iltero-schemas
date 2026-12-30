"""One call makes every check a reader makes of a record, of every change type."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Mapping
from typing import Any

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.change_types.common.kept_assertion_applicability import kept_assertion_applicability_problems
from iltero_schemas.change_types.common.kept_file_problems import (
    first_runtime_file_not_given,
    kept_file_problems,
    only_runtime_files_not_given,
)
from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.change_types.image.kept_attestation import ATTESTATION_NOT_GIVEN, kept_attestation_problems
from iltero_schemas.change_types.image.kept_build_metadata import METADATA_NOT_GIVEN, kept_build_metadata_problems
from iltero_schemas.change_types.image.vulnerability_scan_problems import INDEX_NOT_GIVEN
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.kept_assertions import ASSERTION_NOT_GIVEN
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.kept_inputs import kept_input_problems
from iltero_schemas.models.common.numbered_files import ABSENT, NOT_THE_NAMED_FILE, FileNotGiven
from iltero_schemas.models.common.served_exception_problems import SERVED_NOT_GIVEN
from iltero_schemas.models.iac.runtime_evaluation_files import EVALUATIONS_PER_FILE
from iltero_schemas.models.iac.scanner_result_problems import scanner_evidence_problems
from iltero_schemas.vectors.kept_assertion_applicability_cases import edited_assertion_case
from iltero_schemas.vectors.kept_files import kept_files_of, kept_files_of_case, kept_served_bundles
from iltero_schemas.vectors.reader_files import reader_kept_files
from iltero_schemas.vectors.vector_signing_keys import vector_signing_keys
from tests.conftest import VECTORS, documents
from tests.iac.runtime_records import local_record_of_many_evaluations
from tests.records import every_kept_copy, valid_case_record
from tests.server_runs import verify_es256

# The trust set the vectors' served bundles are read back under.
KEYS = vector_signing_keys()
EVERY_FAILURE = (
    "iac_record_of_a_run_the_server_opened_whose_every_plan_failure_a_served_exception_covers_and_one_check_undecided"
)


NOTHING_ELSE_OPEN = "iac_record_of_a_run_the_server_opened_whose_every_plan_failure_a_served_exception_covers"


def _files(case: str | None = None) -> KeptFiles:
    """The served exceptions every case's plan stage may have kept, and the evaluation inputs and served bundles
    ``case``'s record kept: each in the case's own folder, or else in the folder of the record it is built on."""
    kept = [canonical_bytes(json.loads(path.read_text(encoding="utf-8"))) for path in documents("served_exceptions")]
    kept += every_kept_copy("served-exceptions.json")
    inputs: dict[str, bytes] = {}
    bundles: Mapping[str, bytes] = {}
    assertions: Mapping[str, object] = {}
    plans: Mapping[str, object] = {}
    plan_readings: Mapping[str, bytes] = {}
    if case is not None:
        cases = json.loads((VECTORS / "records_valid" / "iac" / "cases.json").read_text(encoding="utf-8"))
        by_path = kept_files_of_case(next(c for c in cases if c["name"] == case))
        for ref in valid_case_record("iac", case)["evidence_refs"]:
            if ref["path"] in by_path and "/contexts/" in ref["path"]:
                inputs[digest(by_path[ref["path"]])] = by_path[ref["path"]]
        bundles = kept_served_bundles(valid_case_record("iac", case), by_path)
        given = reader_kept_files(valid_case_record("iac", case), by_path)
        assertions, plans, plan_readings = given.assertions, given.plans, given.plan_readings
    return KeptFiles(
        scanner_check_mappings={},
        observations={},
        reports={},
        plans=plans,
        assertions=assertions,
        local_exceptions={},
        served_exceptions={digest(data): data for data in kept},
        inputs=inputs,
        identities={},
        build_metadata={},
        attestations={},
        served_bundles=bundles,
        platform_manifests={},
        package_counts={},
        vulnerability_database_metadata={},
        plan_readings=plan_readings,
        image_indexes={},
        evaluation_files={},
        resolution_files={},
    )


def _problems(record: dict[str, Any], case: str | None = None) -> list[tuple[str, str]]:
    return kept_file_problems(
        CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True}), _files(case), KEYS, verify_es256
    )


def test_a_record_whose_every_claim_a_reader_works_out_again_has_no_problem() -> None:
    assert _problems(valid_case_record("iac", NOTHING_ELSE_OPEN), NOTHING_ELSE_OPEN) == []


def test_a_record_whose_every_failure_is_excepted_and_one_check_undecided_has_no_problem() -> None:
    assert _problems(valid_case_record("iac", EVERY_FAILURE), EVERY_FAILURE) == []


def test_an_exception_the_kept_copy_does_not_hold_is_listed() -> None:
    record = valid_case_record("iac", EVERY_FAILURE)
    record["stages"]["plan"]["served_exceptions"]["excepted_failures"][0]["exception_id"] = "exc_9999"
    assert ("stages.plan.served_exceptions.excepted_failures", SERVED_NOT_GIVEN) in _problems(record)


def test_a_verdict_the_counts_do_not_give_is_listed_even_when_the_model_skipped_the_integrity_checks() -> None:
    record = valid_case_record("iac", EVERY_FAILURE)
    record["stages"]["plan"]["verdict"]["value"] = "not_met"
    record["stages"]["plan"]["verdict"]["reason"] = "every_failure_excepted"
    assert ("stages.plan.verdict", "is not the verdict the stage's counts give") in _problems(record)


def test_a_cases_kept_inputs_are_exactly_the_inputs_its_evaluations_name() -> None:
    car = CAR.model_validate(valid_case_record("iac", NOTHING_ELSE_OPEN), context={SKIP_INTEGRITY_CHECKS: True})
    named = {event.provenance.input_digest for event in car.events_if_listed if event.provenance.scanner_checks is None}
    assert set(_files(NOTHING_ELSE_OPEN).inputs) == named - {None}


def test_an_image_build_gets_every_common_check_and_its_file_checks_but_not_the_plan_digest_check() -> None:
    record = json.loads((VECTORS / "records" / "image" / "local_run_build.json").read_text(encoding="utf-8"))
    car, files = CAR.model_validate(record), _files()
    # The files given keep none of the record's evaluation inputs, not its raw index and not its build tool's metadata
    # file or its attestation, so the vulnerability scan check lists the index it reads each input's findings against,
    # the common checks list each input, and the build metadata and attestation checks list their files.
    problems = kept_input_problems(car, files.inputs)
    assert problems
    assert isinstance(car.change, ImageBuild)
    metadata = kept_build_metadata_problems(car, car.change, files)
    assert metadata == [("change.image.tag_resolution.read_from_evidence_ref", METADATA_NOT_GIVEN)]
    attestation = kept_attestation_problems(car, car.change, files)
    assert attestation == [("change.attestation.evidence_ref", ATTESTATION_NOT_GIVEN)]
    index = [("change.index_evidence_ref", INDEX_NOT_GIVEN)]
    # It keeps no assertion documents either, so each non-built-in event lists its missing document first.
    assertions = kept_assertion_applicability_problems(car, files)
    assert assertions
    assert kept_file_problems(car, files, KEYS, verify_es256) == assertions + index + problems + metadata + attestation


def test_a_problem_the_assertion_check_lists_is_among_the_problems_a_reader_lists() -> None:
    cases = json.loads((VECTORS / "kept_assertion_applicability" / "iac" / "cases.json").read_text(encoding="utf-8"))
    case = next(c for c in cases if c["name"] == "iac_record_whose_assertion_document_is_not_given")
    car, files = edited_assertion_case(case)
    problems = kept_assertion_applicability_problems(car, files)
    assert problems
    assert set(problems) <= set(kept_file_problems(car, files, KEYS, verify_es256))


def test_a_problem_two_checks_both_find_is_listed_once() -> None:
    vector = "iac/local_run_scanned.json"
    record = json.loads((VECTORS / "records" / vector).read_text(encoding="utf-8"))
    files = reader_kept_files(record, kept_files_of(vector))
    car = CAR.model_validate(record)
    scanned = next(event for event in car.events_if_listed if event.provenance.scanner_checks is not None)
    kept = {key: value for key, value in files.assertions.items() if key != scanned.assertion.digest}
    files = dataclasses.replace(files, assertions=kept)
    where = (f"events.{car.events_if_listed.index(scanned)}.assertion", ASSERTION_NOT_GIVEN)
    # The scanner evaluation check and the assertion check each list the event's missing document.
    assert where in scanner_evidence_problems(car, files)
    assert where in kept_assertion_applicability_problems(car, files)
    assert kept_file_problems(car, files, KEYS, verify_es256).count(where) == 1


LOCAL_RUNTIME_CHECK = "iac/local_run_runtime_check"


def _local_runtime_check_problems(**changes: Any) -> list[tuple[str, str]]:
    document = json.loads((VECTORS / "records" / f"{LOCAL_RUNTIME_CHECK}.json").read_text(encoding="utf-8"))
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    files = dataclasses.replace(reader_kept_files(document, kept_files_of(LOCAL_RUNTIME_CHECK)), **changes)
    return kept_file_problems(car, files, KEYS, verify_es256)


def test_a_record_whose_files_are_all_given_lists_no_problem_and_no_file_not_given() -> None:
    problems = _local_runtime_check_problems()
    assert problems == [] and not only_runtime_files_not_given(problems)


def test_an_evaluation_file_that_is_not_given_is_a_problem_of_its_own_type() -> None:
    problems = _local_runtime_check_problems(evaluation_files={})
    assert [where for where, _ in problems] == ["change.evaluations.files.0"]
    assert isinstance(problems[0][1], FileNotGiven) and problems[0][1].digest
    assert only_runtime_files_not_given(problems)


def test_an_evaluation_file_that_differs_from_the_one_the_record_names_is_not_a_file_not_given() -> None:
    files = reader_kept_files(
        json.loads((VECTORS / "records" / f"{LOCAL_RUNTIME_CHECK}.json").read_text(encoding="utf-8")),
        kept_files_of(LOCAL_RUNTIME_CHECK),
    )
    changed = {key: value + b" " for key, value in files.evaluation_files.items()}
    problems = _local_runtime_check_problems(evaluation_files=changed)
    assert [where for where, _ in problems] == ["change.evaluations.files.0"]
    assert not only_runtime_files_not_given(problems)


def test_a_file_not_given_beside_a_problem_of_another_kind_is_not_only_a_file_not_given() -> None:
    assert only_runtime_files_not_given(
        [
            ("a", FileNotGiven(ABSENT, "d", "runtime/evaluations/001.json")),
            ("b", FileNotGiven(ABSENT, "e", "runtime/evaluations/002.json")),
        ]
    )
    # The type is the problem's own, not its wording.
    assert not only_runtime_files_not_given([("a", ABSENT)])
    assert first_runtime_file_not_given(
        [("a", ABSENT), ("b", FileNotGiven(ABSENT, "e", "runtime/evaluations/002.json"))]
    ) == ("b", ABSENT)
    assert not only_runtime_files_not_given(
        [
            ("a", FileNotGiven(ABSENT, "d", "runtime/evaluations/001.json")),
            ("b", "names an assertion document that is not given"),
        ]
    )
    assert not only_runtime_files_not_given([("a", "names an assertion document that is not given")])
    assert not only_runtime_files_not_given([])


def test_a_file_not_given_beside_a_file_that_changed_is_not_only_a_file_not_given() -> None:
    car, change, files = local_record_of_many_evaluations(EVALUATIONS_PER_FILE + 1)
    first, second = (each.digest for each in change.evaluations.files)
    given = {
        key: value + b" " if key == second else value for key, value in files.evaluation_files.items() if key != first
    }
    problems = kept_file_problems(car, dataclasses.replace(files, evaluation_files=given), KEYS, verify_es256)
    assert ("change.evaluations.files.0", ABSENT) in problems
    assert ("change.evaluations.files.1", NOT_THE_NAMED_FILE) in problems
    assert not only_runtime_files_not_given(problems)
    assert first_runtime_file_not_given(problems) == ("change.evaluations.files.0", ABSENT)
