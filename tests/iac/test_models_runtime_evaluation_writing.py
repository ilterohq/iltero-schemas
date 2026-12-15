"""What the writer of a runtime check's evaluations refuses, and what the reader keeps of a file problem."""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.change_types import IacRuntimeCheck
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.numbered_files import NumberedFilesWriterFaultError
from iltero_schemas.models.iac.runtime_check_rows import checks_digest_of
from iltero_schemas.models.iac.runtime_evaluation_files import BYTES_PER_FILE, MAX_CITED_FILES_BYTES
from iltero_schemas.models.iac.runtime_evaluation_reading import read_evaluations
from iltero_schemas.models.iac.runtime_evaluation_writing import record_facts, write_evaluations
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.conftest import VECTORS
from tests.iac.runtime_records import events_of

TRACKED = "iac/tracked_run_runtime_check"
WITHOUT_SCANNER_CHECK = "iac/tracked_run_runtime_check_assertion_without_a_scanner_check"


def _car(name: str, document: dict[str, Any] | None = None) -> CAR:
    given = document or json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    return CAR.model_validate(given, context={SKIP_INTEGRITY_CHECKS: True})


def test_the_writer_refuses_an_evaluation_made_at_another_time_than_the_stage_says() -> None:
    events = events_of(TRACKED)
    events[0] = events[0].model_copy(update={"observed_at": "2020-01-01T00:00:00.000Z"})
    with pytest.raises(NumberedFilesWriterFaultError, match="names the time it was made other than the record's"):
        write_evaluations(events, record_facts(_car(TRACKED)))


def test_the_writer_refuses_an_evaluation_of_another_source_commit_than_the_record() -> None:
    events = events_of(TRACKED)
    changed = events[0].provenance.model_copy(update={"source_commit": "0" * 40})
    events[0] = events[0].model_copy(update={"provenance": changed})
    with pytest.raises(NumberedFilesWriterFaultError, match="names the source commit other than the record's"):
        write_evaluations(events, record_facts(_car(TRACKED)))


def test_the_writer_refuses_an_evaluation_that_names_other_applied_identities_than_the_record() -> None:
    events = events_of(TRACKED)
    checked = events[0].provenance.checked_content.model_copy(update={"identities_digests": ["sha256:" + "1" * 64]})
    events[0] = events[0].model_copy(
        update={"provenance": events[0].provenance.model_copy(update={"checked_content": checked})}
    )
    with pytest.raises(NumberedFilesWriterFaultError, match="names the reading other than the record's"):
        write_evaluations(events, record_facts(_car(TRACKED)))


def test_the_writer_refuses_an_evaluation_of_another_executor_than_the_record() -> None:
    events = events_of(TRACKED)
    executor = events[0].provenance.executor.model_copy(update={"ci_run_id": "1"})
    events[0] = events[0].model_copy(
        update={"provenance": events[0].provenance.model_copy(update={"executor": executor})}
    )
    with pytest.raises(NumberedFilesWriterFaultError, match="names the executor other than the record's"):
        write_evaluations(events, record_facts(_car(TRACKED)))


def test_the_writer_refuses_a_check_a_scanner_decided_whose_evaluation_names_a_compiled_module() -> None:
    events = events_of(TRACKED)
    module = events_of(WITHOUT_SCANNER_CHECK)[0].provenance
    changed = events[0].provenance.model_copy(
        update={"compiled_digest": module.compiled_digest, "compiler": module.compiler}
    )
    events[0] = events[0].model_copy(update={"provenance": changed})
    with pytest.raises(ValueError, match="a check a scanner decided names the module it was compiled into"):
        write_evaluations(events, record_facts(_car(TRACKED)))


def test_the_writer_refuses_a_check_whose_evaluations_say_differently_what_its_row_says_once() -> None:
    events = events_of(TRACKED)
    changed = events[0].provenance.model_copy(update={"assertion_source_digest": "sha256:" + "2" * 64})
    events[0] = events[0].model_copy(update={"provenance": changed})
    with pytest.raises(ValueError, match="say differently what the check's row says once"):
        write_evaluations(events, record_facts(_car(TRACKED)))


def test_the_writer_refuses_a_check_whose_scanner_names_no_version() -> None:
    events = events_of(TRACKED)
    scanner = events[0].provenance.evaluator
    assert scanner is not None
    evaluator = scanner.model_copy(update={"version": None})
    events[0] = events[0].model_copy(
        update={"provenance": events[0].provenance.model_copy(update={"evaluator": evaluator})}
    )
    with pytest.raises(ValueError, match="the scanner that decided a check names its version"):
        write_evaluations(events, record_facts(_car(TRACKED)))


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
    written = write_evaluations(later + first, facts)
    assert [row.assertion.id for row in written.body.checks] == [
        "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED",
        "ILT.IAC.RESOURCE.AWS.S3.A_LATER_CHECK",
    ]
    assert written.body.count == 2 * len(first)
    assert write_evaluations(first + later, facts) == written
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
