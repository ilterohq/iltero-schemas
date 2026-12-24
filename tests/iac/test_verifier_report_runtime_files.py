"""A runtime check's files, as a verification report reads them: each evaluation and resolution file once, one at a
time, whatever the report goes on to say of the record."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import Any

import pytest

from iltero_schemas.change_types import IacRuntimeCheck
from iltero_schemas.change_types.common.kept_file_problems import only_runtime_files_not_given
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.numbered_files import FileNotGiven
from iltero_schemas.models.iac import runtime_resolution_reading as reading_module
from iltero_schemas.models.iac.runtime_evaluation_files import EVALUATIONS_PER_FILE
from iltero_schemas.models.iac.runtime_resolution_files import RESOLUTION_FILES
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from iltero_schemas.vectors.vector_reports import (
    REPORT_VERIFIED_AT,
    REPORT_VERIFIER_VERSION,
    ReportSource,
    report_source,
)
from iltero_schemas.verifier import VerificationReportWithProblems, verification_report
from tests.iac.runtime_records import (
    FilesAskedFor,
    events_of,
    local_record_of_many_evaluations,
    local_record_repeating_an_evaluation_beyond_a_file_not_given,
    resolutions_of,
    with_evaluations_of,
    with_resolutions,
)
from tests.server_runs import verify_es256

LOCAL = {"every_accepted_record_required": False, "record": {"vector": "iac/local_run_runtime_check.json"}}
TRACKED = {"every_accepted_record_required": False, "record": {"vector": "iac/tracked_run_runtime_check.json"}}
ONE_PER_FILE = replace(RESOLUTION_FILES, limits=replace(RESOLUTION_FILES.limits, entries_per_file=1))


def _verified(given: ReportSource) -> VerificationReportWithProblems:
    return verification_report(
        given.record,
        given.files,
        reader_checks_hold=True,
        unpackaged_paths=given.unpackaged_paths,
        statement=given.statement,
        iltero=given.iltero,
        operator=given.operator,
        other_records=(),
        every_accepted_record_required=False,
        records_given_with_a_wrong_file=(),
        records_not_read=(),
        signature_check=verify_es256,
        verifier_version=REPORT_VERIFIER_VERSION,
        verified_at=REPORT_VERIFIED_AT,
    )


def _change_of(car: CAR) -> IacRuntimeCheck:
    assert isinstance(car.change, IacRuntimeCheck)
    return car.change


def _change(given: ReportSource) -> IacRuntimeCheck:
    return _change_of(given.record)


class _ChangesAfterTheFirstAsk(FilesAskedFor):
    """Files that give other bytes each time after the first that one is asked for."""

    def __getitem__(self, key: str) -> bytes:
        again = key in self.asked
        found = super().__getitem__(key)
        return found + b" " if again else found


def _two_evaluation_files() -> ReportSource:
    car, _, files = local_record_of_many_evaluations(EVALUATIONS_PER_FILE + 1)
    return replace(report_source("iac", LOCAL), record=car, files=files)


def test_verifying_a_runtime_record_reads_each_file_once_and_never_holds_two() -> None:
    # A record that holds gets every result that follows from its files, and each file was still asked for once.
    held = report_source("iac", TRACKED)
    evaluations = FilesAskedFor(held.files.evaluation_files)
    resolutions = FilesAskedFor(held.files.resolution_files)
    verified = _verified(
        replace(held, files=replace(held.files, evaluation_files=evaluations, resolution_files=resolutions))
    )
    assert verified.kept_file_problems == ()
    assert verified.report.trust_level.reason != "integrity_failed"
    assert evaluations.asked == [each.digest for each in _change(held).evaluations.files]
    assert resolutions.asked == [each.digest for each in _change(held).resolutions.files]
    # Of two files, the first is let go of before the second is asked for.
    two = _two_evaluation_files()
    asked = FilesAskedFor(two.files.evaluation_files)
    _verified(replace(two, files=replace(two.files, evaluation_files=asked)))
    assert asked.asked == [each.digest for each in _change(two).evaluations.files]
    assert asked.still_held == [0]


def test_an_evaluation_missing_everywhere_is_found_by_the_verifier() -> None:
    given = report_source("iac", TRACKED)
    document = given.record.model_dump(mode="json", by_alias=True)
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    car, files = with_evaluations_of(car, given.files, events_of("iac/tracked_run_runtime_check")[:1])
    stage = car.stages[Stage.RUNTIME]
    coverage = stage.coverage.model_copy(update={"subjects_evaluated": 1})
    car = car.model_copy(update={"stages": {Stage.RUNTIME: stage.model_copy(update={"coverage": coverage})}})
    asked = FilesAskedFor(files.evaluation_files)
    verified = _verified(replace(given, record=car, files=replace(files, evaluation_files=asked)))
    lacking = ("stages.runtime.scanners", "keeps a prowler report that gives an evaluation the record lacks")
    assert lacking in verified.kept_file_problems
    assert verified.report.trust_level.reason == "integrity_failed"
    assert asked.asked == [each.digest for each in _change_of(car).evaluations.files]


def test_a_file_that_would_change_between_two_reads_is_read_once() -> None:
    given = report_source("iac", TRACKED)
    changing: Mapping[str, Any] = {
        "evaluation_files": _ChangesAfterTheFirstAsk(given.files.evaluation_files),
        "resolution_files": _ChangesAfterTheFirstAsk(given.files.resolution_files),
    }
    verified = _verified(replace(given, files=replace(given.files, **changing)))
    assert verified.kept_file_problems == ()
    assert verified.report.trust_level.reason != "integrity_failed"


def test_a_runtime_file_not_given_leaves_each_given_file_read_once() -> None:
    given = _two_evaluation_files()
    first, second = (each.digest for each in _change(given).evaluations.files)
    asked = FilesAskedFor({key: value for key, value in given.files.evaluation_files.items() if key != second})
    verified = _verified(replace(given, files=replace(given.files, evaluation_files=asked)))
    assert asked.asked == [first, second]
    assert asked.still_held == [0]
    assert [where for where, what in verified.kept_file_problems if isinstance(what, FileNotGiven)] == [
        "change.evaluations.files.1"
    ]


def test_the_report_carries_the_resolutions_its_single_pass_read_for_a_runtime_check_and_none_for_another_record() -> (
    None
):
    held = _verified(report_source("iac", TRACKED))
    assert held.resolutions_read is not None and held.resolutions_read.files_read == "complete"
    assert held.resolutions_read.resolutions
    assert (
        _verified(
            report_source("iac", {"every_accepted_record_required": False, "record": {"vector": "iac/local_run.json"}})
        ).resolutions_read
        is None
    )


def test_an_evaluation_sent_again_beyond_a_file_not_given_fails_the_integrity_and_is_not_a_file_not_given() -> None:
    car, _, files = local_record_repeating_an_evaluation_beyond_a_file_not_given()
    source = replace(report_source("iac", LOCAL), record=car, files=files)
    verified = _verified(source)
    assert verified.report.trust_level.reason == "integrity_failed"
    assert verified.report.properties.integrity.state == "failed"
    assert verified.resolutions_read is None
    assert not only_runtime_files_not_given(verified.kept_file_problems)


def test_a_record_whose_integrity_fails_gives_no_resolutions_read() -> None:
    held = report_source("iac", TRACKED)
    changed = {key: value + b" " for key, value in held.files.evaluation_files.items()}
    verified = _verified(replace(held, files=replace(held.files, evaluation_files=changed)))
    assert verified.report.trust_level.reason == "integrity_failed"
    assert verified.resolutions_read is None


def test_the_resolution_files_of_a_record_are_read_once_and_never_two_held(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reading_module, "RESOLUTION_FILES", ONE_PER_FILE)
    given = report_source("iac", TRACKED)
    document = given.record.model_dump(mode="json", by_alias=True)
    files = dict(kept_files_of("iac/tracked_run_runtime_check"))
    document, files = with_resolutions(document, files, resolutions_of(document, files), ONE_PER_FILE)
    car = CAR.model_validate(document)
    kept = reader_kept_files(document, files)
    asked = FilesAskedFor(kept.resolution_files)
    _verified(replace(given, record=car, files=replace(kept, resolution_files=asked)))
    assert asked.asked == [each.digest for each in _change_of(car).resolutions.files]
    assert len(asked.asked) == 2
    assert asked.still_held == [0]
