"""What the writer of a runtime check's evaluations refuses, and what the reader keeps of a file problem."""

from __future__ import annotations

import copy
import json
from collections.abc import Iterator
from dataclasses import replace
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.canonical import digest
from iltero_schemas.change_types import IacRuntimeCheck
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.numbered_files import NumberedFilesWriterFaultError
from iltero_schemas.models.iac.runtime_check_rows import checks_digest_of
from iltero_schemas.models.iac.runtime_evaluation_files import (
    BYTES_PER_FILE,
    EVALUATIONS_PER_FILE,
    MAX_CITED_FILES_BYTES,
)
from iltero_schemas.models.iac.runtime_evaluation_writing import EvaluationFileWriter, RecordFacts, record_facts
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.conftest import VECTORS
from tests.iac.runtime_records import events_of, many_local_events, read_evaluations, write_all_evaluations

TRACKED = "iac/tracked_run_runtime_check"
LOCAL = "iac/local_run_runtime_check"
WITHOUT_SCANNER_CHECK = "iac/tracked_run_runtime_check_assertion_without_a_scanner_check"


def _car(name: str, document: dict[str, Any] | None = None) -> CAR:
    given = document or json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    return CAR.model_validate(given, context={SKIP_INTEGRITY_CHECKS: True})


def test_the_writer_refuses_an_evaluation_made_at_another_time_than_the_stage_says() -> None:
    events = events_of(TRACKED)
    events[0] = events[0].model_copy(update={"observed_at": "2020-01-01T00:00:00.000Z"})
    with pytest.raises(NumberedFilesWriterFaultError, match="names the time it was made other than the record's"):
        write_all_evaluations(events, record_facts(_car(TRACKED)))


def test_the_writer_refuses_an_evaluation_of_another_source_commit_than_the_record() -> None:
    events = events_of(TRACKED)
    changed = events[0].provenance.model_copy(update={"source_commit": "0" * 40})
    events[0] = events[0].model_copy(update={"provenance": changed})
    with pytest.raises(NumberedFilesWriterFaultError, match="names the source commit other than the record's"):
        write_all_evaluations(events, record_facts(_car(TRACKED)))


def test_the_writer_refuses_an_evaluation_that_names_other_applied_identities_than_the_record() -> None:
    events = events_of(TRACKED)
    checked = events[0].provenance.checked_content.model_copy(update={"identities_digests": ["sha256:" + "1" * 64]})
    events[0] = events[0].model_copy(
        update={"provenance": events[0].provenance.model_copy(update={"checked_content": checked})}
    )
    with pytest.raises(NumberedFilesWriterFaultError, match="names the reading other than the record's"):
        write_all_evaluations(events, record_facts(_car(TRACKED)))


def test_the_writer_refuses_an_evaluation_of_another_executor_than_the_record() -> None:
    events = events_of(TRACKED)
    executor = events[0].provenance.executor.model_copy(update={"ci_run_id": "1"})
    events[0] = events[0].model_copy(
        update={"provenance": events[0].provenance.model_copy(update={"executor": executor})}
    )
    with pytest.raises(NumberedFilesWriterFaultError, match="names the executor other than the record's"):
        write_all_evaluations(events, record_facts(_car(TRACKED)))


def test_the_writer_refuses_a_check_a_scanner_decided_whose_evaluation_names_a_compiled_module() -> None:
    events = events_of(TRACKED)
    module = events_of(WITHOUT_SCANNER_CHECK)[0].provenance
    changed = events[0].provenance.model_copy(
        update={"compiled_digest": module.compiled_digest, "compiler": module.compiler}
    )
    events[0] = events[0].model_copy(update={"provenance": changed})
    with pytest.raises(ValueError, match="a check a scanner decided names the module it was compiled into"):
        write_all_evaluations(events, record_facts(_car(TRACKED)))


def test_the_writer_refuses_a_check_whose_evaluations_say_differently_what_its_row_says_once() -> None:
    events = events_of(TRACKED)
    changed = events[0].provenance.model_copy(update={"assertion_source_digest": "sha256:" + "2" * 64})
    events[0] = events[0].model_copy(update={"provenance": changed})
    with pytest.raises(ValueError, match="say differently what the check's row says once"):
        write_all_evaluations(events, record_facts(_car(TRACKED)))


def test_the_writer_refuses_a_check_whose_scanner_names_no_version() -> None:
    events = events_of(TRACKED)
    scanner = events[0].provenance.evaluator
    assert scanner is not None
    evaluator = scanner.model_copy(update={"version": None})
    events[0] = events[0].model_copy(
        update={"provenance": events[0].provenance.model_copy(update={"evaluator": evaluator})}
    )
    with pytest.raises(ValueError, match="the scanner that decided a check names its version"):
        write_all_evaluations(events, record_facts(_car(TRACKED)))


def test_a_file_listed_larger_than_a_file_may_be_is_refused_before_any_file_is_opened() -> None:
    document = copy.deepcopy(json.loads((VECTORS / "records" / f"{TRACKED}.json").read_text(encoding="utf-8")))
    entry = next(ref for ref in document["evidence_refs"] if ref["ref_id"] == "runtime/evaluations/001.json")
    entry["size_bytes"] = 6 * 1024 * 1024
    with pytest.raises(ValidationError, match="larger than a file may be"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def _second_check(events: list[AssuranceEvent], assertion_id: str) -> list[AssuranceEvent]:
    """``events`` as the evaluations of a check of another assertion."""
    return [
        event.model_copy(update={"assertion": event.assertion.model_copy(update={"id": assertion_id})})
        for event in events
    ]


def test_the_rows_of_two_checks_are_sorted_by_assertion_and_the_files_name_the_digest_of_both() -> None:
    facts = record_facts(_car(WITHOUT_SCANNER_CHECK))
    first = events_of(WITHOUT_SCANNER_CHECK)
    later = _second_check(first, "ILT.IAC.RESOURCE.AWS.S3.A_LATER_CHECK")
    written = write_all_evaluations(later + first, facts)
    assert [row.assertion.id for row in written.body.checks] == [
        "ILT.IAC.RESOURCE.AWS.RDS.DEPLOYED_STORAGE_ENCRYPTED",
        "ILT.IAC.RESOURCE.AWS.S3.A_LATER_CHECK",
    ]
    assert written.body.count == 2 * len(first)
    assert write_all_evaluations(first + later, facts) == written
    assert json.loads(written.files[0])["checks_digest"] == checks_digest_of(written.body.checks)
    assert checks_digest_of(written.body.checks) != checks_digest_of(written.body.checks[:1])


class _RecordingFiles(dict[str, bytes]):
    """Evaluation files that remember each digest asked for."""

    def __init__(self, files: dict[str, bytes]) -> None:
        super().__init__(files)
        self.asked: list[str] = []

    def get(self, key: str, default: Any = None) -> Any:
        self.asked.append(key)
        return super().get(key, default)


def test_no_evaluation_file_is_opened_when_the_register_gives_one_larger_than_a_file_may_be() -> None:
    document = json.loads((VECTORS / "records" / f"{TRACKED}.json").read_text(encoding="utf-8"))
    car = _car(TRACKED)
    assert isinstance(car.change, IacRuntimeCheck)
    path = next(ref["path"] for ref in document["evidence_refs"] if ref["ref_id"] == "runtime/evaluations/001.json")
    larger = [
        ref.model_copy(update={"size_bytes": BYTES_PER_FILE + 1}) if ref.path == path else ref
        for ref in car.evidence_refs
    ]
    files = reader_kept_files(document, kept_files_of(TRACKED))
    recording = _RecordingFiles(dict(files.evaluation_files))
    read = read_evaluations(
        car.model_copy(update={"evidence_refs": larger}), car.change, replace(files, evaluation_files=recording)
    )
    assert read.problems
    assert recording.asked == []


def test_a_record_whose_register_sizes_pass_the_most_bytes_of_cited_files_is_refused() -> None:
    document = json.loads((VECTORS / "records" / f"{TRACKED}.json").read_text(encoding="utf-8"))
    kept = next(ref for ref in document["evidence_refs"] if ref["ref_id"] == "runtime/compiled.json")
    kept["size_bytes"] = MAX_CITED_FILES_BYTES
    evaluation_file = next(ref for ref in document["evidence_refs"] if ref["ref_id"] == "runtime/evaluations/001.json")
    assert evaluation_file["size_bytes"] <= BYTES_PER_FILE
    with pytest.raises(ValidationError):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def _local_facts() -> RecordFacts:
    return record_facts(_car(LOCAL))


class _Given:
    """Evaluations that count how many have been given since the start of the latest time they were asked for."""

    def __init__(self, events: list[AssuranceEvent]) -> None:
        self._events = events
        self.given = 0
        self.asked = 0

    def __call__(self) -> Iterator[AssuranceEvent]:
        self.asked += 1
        self.given = 0
        for event in self._events:
            self.given += 1
            yield event


def test_the_writer_takes_the_evaluations_from_a_generator_and_gives_each_file_as_it_fills() -> None:
    events = many_local_events(2 * EVALUATIONS_PER_FILE + 1)
    source = _Given(events)
    writing = EvaluationFileWriter(source, _local_facts())
    files = writing.files()
    first = next(files)
    # The first file is given once the evaluation that does not fit in it has been read, and no later one has.
    assert source.asked == 2 and source.given == EVALUATIONS_PER_FILE + 1
    assert json.loads(first)["number"] == 1
    rest = list(files)
    assert len(rest) == 2
    assert [digest(each) for each in [first, *rest]] == [each.digest for each in writing.body.files]
    assert writing.body.count == len(events)


def test_the_writer_gives_the_same_files_from_a_generator_as_from_a_list_of_the_evaluations() -> None:
    events = many_local_events(EVALUATIONS_PER_FILE + 1)
    written = write_all_evaluations(events, _local_facts())
    writing = EvaluationFileWriter(lambda: (each for each in events), _local_facts())
    assert list(writing.files()) == written.files
    assert writing.body == written.body


def test_the_body_is_not_known_until_every_file_has_been_given() -> None:
    writing = EvaluationFileWriter(lambda: many_local_events(3), _local_facts())
    with pytest.raises(ValueError, match="the body is known when every file has been given"):
        writing.body  # noqa: B018
    list(writing.files())
    assert writing.body.count == 3


def test_the_writer_refuses_evaluations_that_are_not_in_the_order_of_the_files() -> None:
    events = many_local_events(3)
    writing = EvaluationFileWriter(lambda: reversed(events), _local_facts())
    with pytest.raises(NumberedFilesWriterFaultError, match="strictly increasing order"):
        list(writing.files())


def test_the_writer_refuses_evaluations_that_are_not_the_same_each_time_they_are_given() -> None:
    events = many_local_events(4)
    asked: list[int] = []

    def source() -> list[AssuranceEvent]:
        asked.append(1)
        return events if len(asked) == 1 else events[:-1]

    writing = EvaluationFileWriter(source, _local_facts())
    with pytest.raises(NumberedFilesWriterFaultError, match="the same each time they are given"):
        list(writing.files())


def _with_reason(event: AssuranceEvent, reason: str) -> AssuranceEvent:
    return event.model_copy(update={"evaluation": event.evaluation.model_copy(update={"status_reason": reason})})


def test_the_writer_refuses_evaluations_whose_outcomes_are_swapped_between_the_two_times_they_are_given() -> None:
    events = many_local_events(2)
    unavailable, unresolved = "evaluator_unavailable", "subject_unresolved"
    asked: list[int] = []

    def source() -> list[AssuranceEvent]:
        asked.append(1)
        reasons = (unavailable, unresolved) if len(asked) == 1 else (unresolved, unavailable)
        return [_with_reason(event, reason) for event, reason in zip(events, reasons, strict=True)]

    writing = EvaluationFileWriter(source, _local_facts())
    with pytest.raises(NumberedFilesWriterFaultError, match="the same each time they are given"):
        list(writing.files())


def test_the_writer_checks_the_second_time_the_evaluations_are_given_against_what_the_record_says_once() -> None:
    events = many_local_events(2)
    other = events[1].model_copy(update={"observed_at": "2000-01-01T00:00:00Z"})
    asked: list[int] = []

    def source() -> list[AssuranceEvent]:
        asked.append(1)
        return events if len(asked) == 1 else [events[0], other]

    writing = EvaluationFileWriter(source, _local_facts())
    with pytest.raises(NumberedFilesWriterFaultError, match="the time it was made"):
        list(writing.files())
