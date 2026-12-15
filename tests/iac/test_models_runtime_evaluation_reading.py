"""A runtime check's evaluations read from the files its record lists, and what they say with its record."""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import pytest

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.change_types import IacRuntimeCheck
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.coverage_gaps import CountGap, EvaluatorDidNotDecideGap
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.numbered_files import (
    ENTRIES_OUT_OF_ORDER,
    NumberedFilesWriterFaultError,
    file_document,
    read_numbered_file,
    split_into_files,
)
from iltero_schemas.models.iac.runtime_check_rows import checks_digest_of
from iltero_schemas.models.iac.runtime_evaluation_files import (
    EVALUATION_FILES,
    evaluation_file_path,
    evaluation_files_identity,
)
from iltero_schemas.models.iac.runtime_evaluation_reading import read_evaluations
from iltero_schemas.models.iac.runtime_evaluation_writing import record_facts, write_evaluations
from iltero_schemas.models.iac.runtime_record_rows import row_count_problems
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.conftest import VECTORS

RUNTIME_NAMES = sorted(
    f"iac/{path.stem}" for path in (VECTORS / "records" / "iac").iterdir() if "runtime_check" in path.name
)
TRACKED = "iac/tracked_run_runtime_check"
FAILED_AND_MISSED = "iac/tracked_run_runtime_check_failed_and_missed_instance"


def _document(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    return document


def _read(name: str, document: dict[str, Any] | None = None) -> tuple[CAR, IacRuntimeCheck, KeptFiles]:
    given = _document(name) if document is None else document
    car = CAR.model_validate(given, context={SKIP_INTEGRITY_CHECKS: True})
    assert isinstance(car.change, IacRuntimeCheck)
    return car, car.change, reader_kept_files(given, kept_files_of(name))


@pytest.mark.parametrize("name", RUNTIME_NAMES)
def test_the_files_of_every_runtime_sample_give_the_evaluations_its_rows_count(name: str) -> None:
    car, change, files = _read(name)
    read = read_evaluations(car, change, files)
    assert read.problems == []
    assert len(read.events) == change.evaluations.count


@pytest.mark.parametrize("name", RUNTIME_NAMES)
def test_the_writer_reproduces_the_files_and_the_body_of_every_runtime_sample(name: str) -> None:
    car, change, files = _read(name)
    events = read_evaluations(car, change, files).events
    written = write_evaluations(events, record_facts(car))
    assert written.body == change.evaluations
    assert [digest(each) for each in written.files] == [each.digest for each in change.evaluations.files]


def test_a_runtime_stage_holds_one_evaluation_for_each_assertion_and_subject() -> None:
    car, change, files = _read(TRACKED)
    identity = evaluation_files_identity(
        car.run.id,
        car.unit,
        car.stages[Stage.RUNTIME].redaction.input.digest,
        checks_digest_of(change.evaluations.checks),
    )
    kept = next(iter(files.evaluation_files.values()))
    entries = json.loads(kept)["evaluations"]
    twice = canonical_bytes(file_document(EVALUATION_FILES, identity, 1, [entries[0], entries[0]]))
    problem = read_numbered_file(EVALUATION_FILES, identity, twice, digest(twice), 1)
    assert getattr(problem, "message", None) == ENTRIES_OUT_OF_ORDER
    parsed = [EVALUATION_FILES.parse(each, identity) for each in entries]
    with pytest.raises(NumberedFilesWriterFaultError, match="strictly increasing order"):
        list(split_into_files(EVALUATION_FILES, identity, [parsed[0], parsed[0]]))


def test_a_file_names_the_digest_of_the_check_rows_it_was_written_for() -> None:
    document = _document(TRACKED)
    document["change"]["evaluations"]["checks"][0]["scanner_checks"]["digest"] = "sha256:" + "1" * 64
    car, change, files = _read(TRACKED, document)
    read = read_evaluations(car, change, files)
    assert [where for where, _ in read.problems] == ["change.evaluations.files.0"]
    assert read.events == []


def test_the_digest_of_the_check_rows_follows_what_each_row_names_of_its_check() -> None:
    _, change, _ = _read(TRACKED)
    rows = change.evaluations.checks
    base = checks_digest_of(rows)
    other = "sha256:" + "2" * 64
    assert checks_digest_of(rows) == base
    moved = [
        rows[0].model_copy(update={"assertion": rows[0].assertion.model_copy(update={"digest": other})}),
        rows[0].model_copy(update={"assertion": rows[0].assertion.model_copy(update={"version": "9.9.9"})}),
        rows[0].model_copy(update={"assertion": rows[0].assertion.model_copy(update={"id": "ILT.OTHER"})}),
    ]
    assert all(checks_digest_of([row]) != checks_digest_of(rows) for row in moved)
    assert rows[0].scanner_checks is not None
    changed = rows[0].model_copy(update={"scanner_checks": rows[0].scanner_checks.model_copy(update={"digest": other})})
    assert checks_digest_of([changed]) != base
    counted = rows[0].model_copy(update={"outcomes": rows[0].outcomes[:1]})
    assert checks_digest_of([counted]) == base


def test_a_file_names_the_reading_the_record_names() -> None:
    car, change, files = _read(TRACKED)
    identity = evaluation_files_identity(
        car.run.id, car.unit, "sha256:" + "3" * 64, checks_digest_of(change.evaluations.checks)
    )
    data = next(iter(files.evaluation_files.values()))
    problem = read_numbered_file(EVALUATION_FILES, identity, data, digest(data), 1)
    assert getattr(problem, "type", None) == "of_another_list"


def test_a_file_that_is_not_given_gets_the_message_that_it_is_not_given() -> None:
    car, change, files = _read(TRACKED)
    without = replace(files, evaluation_files={})
    read = read_evaluations(car, change, without)
    assert read.events == []
    assert read.problems and "not given" in read.problems[0][1]


def test_a_changed_file_is_not_the_file_the_record_names() -> None:
    car, change, files = _read(TRACKED)
    changed = {key: value + b" " for key, value in files.evaluation_files.items()}
    read = read_evaluations(car, change, replace(files, evaluation_files=changed))
    assert read.problems and "not the file its digest names" in read.problems[0][1]


def test_a_row_whose_count_differs_from_the_files_does_not_describe_them() -> None:
    document = _document(FAILED_AND_MISSED)
    row = document["change"]["evaluations"]["checks"][0]
    outcome = max(row["outcomes"], key=lambda each: each["count"])
    outcome["count"] += 1
    other = min((each for each in row["outcomes"] if each is not outcome), key=lambda each: each["count"], default=None)
    assert other is not None
    other["count"] -= 1
    if other["count"] == 0:
        row["outcomes"].remove(other)
    car, change, files = _read(FAILED_AND_MISSED, document)
    read = read_evaluations(car, change, files)
    assert read.problems
    assert read.problems[0][0].startswith("change.evaluations.checks")


def test_the_evaluations_the_record_lists_are_the_first_of_their_order() -> None:
    car, change, files = _read(FAILED_AND_MISSED)
    assert change.evaluations.failed_or_undecided
    # Past the record's own checks, which refuse an empty list beside a failure: the files are what finds it.
    emptied = change.model_copy(
        update={"evaluations": change.evaluations.model_copy(update={"failed_or_undecided": []})}
    )
    read = read_evaluations(car.model_copy(update={"change": emptied}), emptied, files)
    assert [where for where, _ in read.problems] == ["change.evaluations.failed_or_undecided"]


EXCEPTED = "does not count the failed checks the exceptions the stage names cover in full"
COMBINED = "does not count the combined statuses of the stage's evaluations"
PER_EVALUATOR = "does not count, for each evaluator, the statuses of the evaluations it gave"
PASSES = {"error": 0, "fail": 0, "not_applicable": 0, "not_evaluated": 0, "pass": 2, "unknown": 0}
DID_NOT_DECIDE = EvaluatorDidNotDecideGap(
    kind="evaluator_did_not_decide", engine="prowler", reason="subject_unresolved", count=1
)


def _coverage_problems(**changes: object) -> list[str]:
    """What ``row_count_problems`` says of the tracked sample's stage after ``changes`` to its coverage, which are made
    past the coverage's own checks so the rows are what finds them."""
    car, change, _ = _read(TRACKED)
    coverage = car.stages[Stage.RUNTIME].coverage.model_copy(update=changes)
    return [what for _, what in row_count_problems("stages.runtime", coverage, change.evaluations.checks)]


def test_the_stage_of_every_runtime_sample_counts_what_its_rows_give() -> None:
    assert _coverage_problems() == []


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"assertions_evaluated": 0}, "does not count the assertions the stage's evaluations reached a result for"),
        ({"subjects_evaluated": 5}, "does not count the subjects the stage's evaluations reached a result for"),
        ({"subjects_evaluated": 0}, "does not count the subjects the stage's evaluations reached a result for"),
        ({"evaluations": 3}, "does not count one evaluation per assertion and subject of the stage"),
        (
            {"failed_checks_excepted": 1},
            EXCEPTED,
        ),
        (
            {
                "status_counts": {
                    "error": 0,
                    "fail": 0,
                    "not_applicable": 0,
                    "not_evaluated": 0,
                    "pass": 2,
                    "unknown": 0,
                }
            },
            COMBINED,
        ),
        (
            {"evaluator_status_counts": {}},
            PER_EVALUATOR,
        ),
        (
            {"gaps": [CountGap(kind="subject_unresolved", count=1, stage=None)]},
            "does not count, for each reason, the verdicts of the stage that the reason left without a decision",
        ),
        (
            {
                "gaps": [
                    EvaluatorDidNotDecideGap(
                        kind="evaluator_did_not_decide", engine="prowler", reason="subject_unresolved", count=1
                    )
                ]
            },
            "does not count, for each evaluator and reason, the evaluations that could not decide",
        ),
    ],
    ids=[
        "assertions_evaluated",
        "subjects_evaluated_above_what_the_rows_reach",
        "subjects_evaluated_below_what_the_rows_reach",
        "evaluations",
        "failed_checks_excepted",
        "status_counts",
        "evaluator_status_counts",
        "no_decision_gaps",
        "evaluator_did_not_decide_gap",
    ],
)
def test_a_count_of_the_stage_that_is_not_what_its_rows_give_is_found_from_the_rows_alone(
    changes: dict[str, object], message: str
) -> None:
    assert any(message in what for what in _coverage_problems(**changes))


def test_the_register_names_each_file_the_body_lists_at_its_path() -> None:
    document = _document(TRACKED)
    listed = document["change"]["evaluations"]["files"][0]["digest"]
    entry = next(ref for ref in document["evidence_refs"] if ref["digest"] == listed)
    assert entry["path"] == evaluation_file_path(document["unit"], 1)
