"""A runtime check's evaluations read from the files its record lists, and what they say with its record."""

from __future__ import annotations

import json
import sys
from collections.abc import Iterator, Mapping
from dataclasses import replace
from typing import Any, Literal

import pytest

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.change_types import IacRuntimeCheck
from iltero_schemas.change_types.common.kept_file_problems import only_runtime_files_not_given
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.coverage_gaps import CountGap, EvaluatorDidNotDecideGap
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.numbered_files import (
    ABSENT,
    ENTRIES_OUT_OF_ORDER,
    FileNotGiven,
    FileProblem,
    NumberedFilesWriterFaultError,
    file_document,
    read_numbered_file,
    split_into_files,
)
from iltero_schemas.models.iac.runtime_check_rows import checks_digest_of
from iltero_schemas.models.iac.runtime_evaluation_files import (
    EVALUATION_FILES,
    EVALUATIONS_PER_FILE,
    evaluation_file_path,
    evaluation_files_identity,
)
from iltero_schemas.models.iac.runtime_evaluation_reading import (
    LISTED_NOT_THE_FIRST,
    LISTED_WHERE,
    ROW_NOT_COUNTED_BY_THE_FILES,
    SUBJECTS_NOT_COUNTED,
    IgnoreEvaluations,
    _EvaluationTally,
    _identity,
    listed_files,
)
from iltero_schemas.models.iac.runtime_evaluation_writing import record_facts
from iltero_schemas.models.iac.runtime_record_rows import row_count_problems
from iltero_schemas.models.iac.runtime_resolution_reading import ResolutionsRead, read_resolutions
from iltero_schemas.models.iac.runtime_scanner_problems import runtime_scanner_problems
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.conftest import VECTORS
from tests.iac.runtime_records import (
    checked_evaluations,
    local_record_of_many_evaluations,
    local_record_whose_last_evaluation_is_about_a_resolved_resource,
    read_evaluations,
    write_all_evaluations,
)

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
    written = write_all_evaluations(events, record_facts(car))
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


class _OneAtATime(Mapping[str, bytes]):
    """Evaluation files given by digest, each a new copy of its bytes, that remember what was asked for and, each time
    one is asked for, how many holders the one asked for before it still has beyond this mapping."""

    def __init__(self, files: Mapping[str, bytes]) -> None:
        self._files = {key: bytearray(value) for key, value in files.items()}
        self.asked: list[str] = []
        self.still_held: list[int] = []
        self._previous: bytes | None = None

    def __getitem__(self, key: str) -> bytes:
        if self._previous is not None:
            # One for this mapping's own reference and one for the argument of the call that counts them. This sees only
            # references the interpreter counts, which is what a reader holding a file in a list or a variable would
            # add; it cannot see a copy the reader made of the bytes (a slice or a decoded text).
            self.still_held.append(sys.getrefcount(self._previous) - 2)
        self.asked.append(key)
        self._previous = bytes(self._files[key])
        return self._previous

    def __iter__(self) -> Iterator[str]:
        return iter(self._files)

    def __len__(self) -> int:
        return len(self._files)


class _EachEvaluation:
    """The places of the evaluations an observer is given, in the order it is given them."""

    def __init__(self) -> None:
        self.places: list[int] = []

    def see(self, index: int, event: AssuranceEvent) -> None:
        self.places.append(index)


def test_a_record_of_two_files_is_read_one_file_at_a_time_and_each_file_once() -> None:
    car, change, files = local_record_of_many_evaluations(EVALUATIONS_PER_FILE + 1)
    assert [each.count for each in change.evaluations.files] == [EVALUATIONS_PER_FILE, 1]
    given = _OneAtATime(files.evaluation_files)
    each = _EachEvaluation()
    assert checked_evaluations(car, change, replace(files, evaluation_files=given), each).problems == []
    assert given.asked == [listed.digest for listed in change.evaluations.files]
    assert given.still_held == [0]
    assert each.places == list(range(EVALUATIONS_PER_FILE + 1))


def test_nothing_is_taken_from_the_second_file_when_the_listing_is_refused() -> None:
    car, change, files = local_record_of_many_evaluations(EVALUATIONS_PER_FILE + 1)
    refused = change.model_copy(update={"evaluations": change.evaluations.model_copy(update={"count": 1})})
    given = _OneAtATime(files.evaluation_files)
    assert checked_evaluations(car, refused, replace(files, evaluation_files=given), IgnoreEvaluations()).problems
    assert given.asked == []


def test_a_file_that_is_not_given_among_two_is_the_only_problem_and_the_files_given_are_still_read_once() -> None:
    car, change, files = local_record_of_many_evaluations(EVALUATIONS_PER_FILE + 1)
    second = change.evaluations.files[1].digest
    given = _OneAtATime({key: value for key, value in files.evaluation_files.items() if key != second})
    problems = checked_evaluations(car, change, replace(files, evaluation_files=given), IgnoreEvaluations()).problems
    assert problems == [("change.evaluations.files.1", ABSENT)]
    assert isinstance(problems[0][1], FileNotGiven)
    assert problems[0][1].digest == second
    assert given.asked == [each.digest for each in change.evaluations.files]


def test_nothing_of_the_first_file_is_reported_when_the_last_file_does_not_pass() -> None:
    car, change, files = local_record_of_many_evaluations(EVALUATIONS_PER_FILE + 1)
    second = change.evaluations.files[1].digest
    changed = {key: value + b" " if key == second else value for key, value in files.evaluation_files.items()}
    problems = checked_evaluations(car, change, replace(files, evaluation_files=changed), IgnoreEvaluations()).problems
    assert [where for where, _ in problems] == ["change.evaluations.files.1"]


def test_an_evaluation_the_files_hold_and_no_row_counts_is_found_in_the_last_file() -> None:
    car, change, files = local_record_of_many_evaluations(EVALUATIONS_PER_FILE + 1)
    row = change.evaluations.checks[0]
    counted = row.outcomes[0].model_copy(update={"count": row.outcomes[0].count - 1})
    short = change.model_copy(
        update={
            "evaluations": change.evaluations.model_copy(
                update={"checks": [row.model_copy(update={"outcomes": [counted]})]}
            )
        }
    )
    problems = checked_evaluations(car, short, files, IgnoreEvaluations()).problems
    assert [where for where, _ in problems] == ["change.evaluations.checks.0"]


def _without_the_first_file(files: KeptFiles, change: IacRuntimeCheck) -> KeptFiles:
    first = change.evaluations.files[0].digest
    return replace(
        files, evaluation_files={key: value for key, value in files.evaluation_files.items() if key != first}
    )


def test_a_file_not_given_does_not_hide_what_the_files_given_prove() -> None:
    car, change, files = local_record_whose_last_evaluation_is_about_a_resolved_resource()
    checked = checked_evaluations(car, change, _without_the_first_file(files, change), IgnoreEvaluations())
    assert checked.files_read == "some_not_given"
    assert checked.problems[0] == ("change.evaluations.files.0", ABSENT)
    assert [where for where, _ in checked.problems[1:]] == ["evaluations"]


def test_a_file_not_given_leaves_out_what_only_every_file_can_show() -> None:
    car, change, files = local_record_of_many_evaluations(EVALUATIONS_PER_FILE + 1)
    checked = checked_evaluations(car, change, _without_the_first_file(files, change), IgnoreEvaluations())
    assert checked.files_read == "some_not_given"
    assert checked.problems == [("change.evaluations.files.0", ABSENT)]


def test_the_scanner_check_lists_what_the_files_given_prove_beside_a_file_not_given() -> None:
    car, change, files = local_record_whose_last_evaluation_is_about_a_resolved_resource()
    problems = runtime_scanner_problems(car, change, _without_the_first_file(files, change))
    assert ("change.evaluations.files.0", ABSENT) in problems
    assert any(where == "evaluations" for where, _ in problems)


def test_a_file_changed_beside_a_file_not_given_is_a_refusal_of_the_files() -> None:
    car, change, files = local_record_of_many_evaluations(EVALUATIONS_PER_FILE + 1)
    first, second = (each.digest for each in change.evaluations.files)
    changed = {key: value + b" " if key == second else value for key, value in files.evaluation_files.items()}
    given = {key: value for key, value in changed.items() if key != first}
    checked = checked_evaluations(car, change, replace(files, evaluation_files=given), IgnoreEvaluations())
    assert checked.files_read == "refused"
    assert [where for where, _ in checked.problems] == ["change.evaluations.files.0", "change.evaluations.files.1"]


def test_a_stage_with_no_report_and_a_reading_that_is_not_empty_is_listed_whatever_the_files_give() -> None:
    car, change, files = local_record_of_many_evaluations(EVALUATIONS_PER_FILE + 1)
    stage = car.stages[Stage.RUNTIME].model_copy(update={"scanners": None})
    unscanned = car.model_copy(update={"stages": {**car.stages, Stage.RUNTIME: stage}})
    missing = ("stages.runtime.scanners", "is missing although the reading is not empty")
    for given in (files, replace(files, evaluation_files={})):
        assert missing in runtime_scanner_problems(unscanned, change, given)


def _tally_after(car: CAR, change: IacRuntimeCheck, files: KeptFiles) -> _EvaluationTally:
    """The tally of the evaluations of every file the record lists, as if the record were the one given."""
    tally = _EvaluationTally(car, change, IgnoreEvaluations(), read_resolutions(car, change, files))
    identity = _identity(car, change)
    for place, each in enumerate(listed_files(car, change), 1):
        found = read_numbered_file(
            EVALUATION_FILES, identity, files.evaluation_files.get(each.digest), each.digest, place
        )
        assert not isinstance(found, FileProblem)
        for evaluation in found.entries:
            tally.see(evaluation)
    return tally


def test_a_row_that_counts_fewer_evaluations_than_the_files_given_hold_is_proved_without_the_other_files() -> None:
    car, change, files = _read(TRACKED)
    row = change.evaluations.checks[0]
    counted = [outcome.model_copy(update={"count": 0}) for outcome in row.outcomes]
    short = change.model_copy(
        update={
            "evaluations": change.evaluations.model_copy(
                update={"checks": [row.model_copy(update={"outcomes": counted})]}
            )
        }
    )
    problems = _tally_after(car, short, files).definite_problems()
    assert ("change.evaluations.checks.0", ROW_NOT_COUNTED_BY_THE_FILES) in problems
    assert _tally_after(car, change, files).definite_problems() == []


def test_more_resources_that_reached_a_result_than_the_stage_counts_is_proved_without_the_other_files() -> None:
    car, change, files = _read(TRACKED)
    stage = car.stages[Stage.RUNTIME]
    fewer = stage.model_copy(update={"coverage": stage.coverage.model_copy(update={"subjects_evaluated": 1})})
    short = car.model_copy(update={"stages": {**car.stages, Stage.RUNTIME: fewer}})
    problems = _tally_after(short, change, files).definite_problems()
    assert ("stages.runtime.coverage", SUBJECTS_NOT_COUNTED) in problems


def test_a_listed_evaluation_the_record_leaves_out_before_its_last_is_proved_without_the_other_files() -> None:
    car, change, files = _read("iac/local_run_runtime_check")
    assert len(change.evaluations.failed_or_undecided) == 3
    skipping = change.model_copy(
        update={
            "evaluations": change.evaluations.model_copy(
                update={"failed_or_undecided": change.evaluations.failed_or_undecided[1:]}
            )
        }
    )
    assert (LISTED_WHERE, LISTED_NOT_THE_FIRST) in _tally_after(car, skipping, files).definite_problems()
    # A list that is the start of the order is no problem, whatever files are not given.
    assert _tally_after(car, change, files).definite_problems() == []


def test_a_row_that_counts_fewer_evaluations_than_a_file_given_holds_fails_the_integrity_beside_a_file_not_given() -> (
    None
):
    car, change, files = local_record_of_many_evaluations(EVALUATIONS_PER_FILE + 3)
    row = change.evaluations.checks[0]
    counted = [outcome.model_copy(update={"count": 2}) for outcome in row.outcomes]
    short = change.model_copy(
        update={
            "evaluations": change.evaluations.model_copy(
                update={"checks": [row.model_copy(update={"outcomes": counted})]}
            )
        }
    )
    checked = checked_evaluations(car, short, _without_the_first_file(files, change), IgnoreEvaluations())
    assert checked.files_read == "some_not_given"
    assert ("change.evaluations.checks.0", ROW_NOT_COUNTED_BY_THE_FILES) in checked.problems
    assert not only_runtime_files_not_given(checked.problems)


def test_a_problem_after_a_file_not_given_names_its_place_in_the_order_of_all_the_files() -> None:
    car, change, files = local_record_whose_last_evaluation_is_about_a_resolved_resource()
    checked = checked_evaluations(car, change, _without_the_first_file(files, change), IgnoreEvaluations())
    # The unresolved evaluation is the last of EVALUATIONS_PER_FILE + 1, so its place counts the file left out.
    assert [(where, what) for where, what in checked.problems if where == "evaluations"]
    not_evaluations = _tally_after_without_first(car, change, files)
    assert not_evaluations.index == EVALUATIONS_PER_FILE + 1


def _tally_after_without_first(car: CAR, change: IacRuntimeCheck, files: KeptFiles) -> _EvaluationTally:
    tally = _EvaluationTally(car, change, IgnoreEvaluations(), read_resolutions(car, change, files))
    identity = _identity(car, change)
    for place, each in enumerate(listed_files(car, change), 1):
        data = None if place == 1 else files.evaluation_files.get(each.digest)
        found = read_numbered_file(EVALUATION_FILES, identity, data, each.digest, place)
        if isinstance(found, FileProblem):
            tally.skip(each.count)
        else:
            for evaluation in found.entries:
                tally.see(evaluation)
    return tally


@pytest.mark.parametrize("files_read", ["some_not_given", "refused"])
def test_the_subject_check_is_skipped_when_the_resolutions_are_not_complete(
    files_read: Literal["some_not_given", "refused"],
) -> None:
    car, change, files = local_record_of_many_evaluations(1)
    incomplete = ResolutionsRead([], files_read, [])
    assert _EvaluationTally(car, change, IgnoreEvaluations(), incomplete)._resolved is None
    complete = _EvaluationTally(car, change, IgnoreEvaluations(), read_resolutions(car, change, files))
    assert complete._resolved is not None
