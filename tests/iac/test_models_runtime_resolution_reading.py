"""What a reader makes of the files that hold a runtime check's resolved resources: one file at a time, each checked
against its digest before anything is read, and every entry worked out again from the applied identities documents.

A real record fills a second file after 5,000 resolutions; these tests lower the entries a file may hold to one, so the
two resolutions of the sample record fill two files."""

from __future__ import annotations

import json
import sys
from collections.abc import Iterator, Mapping
from dataclasses import replace
from typing import Any

import pytest

from iltero_schemas.change_types import IacRuntimeCheck
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.numbered_files import ABSENT, NOT_THE_NAMED_FILE, FileNotGiven
from iltero_schemas.models.iac import runtime_resolution_reading as reading_module
from iltero_schemas.models.iac.runtime_evaluation_reading import IgnoreEvaluations
from iltero_schemas.models.iac.runtime_resolution_files import (
    RESOLUTION_FILES,
    RuntimeResolutionEntry,
    resolution_file_path,
)
from iltero_schemas.models.iac.runtime_resolution_reading import (
    APPLIED_IDENTITIES_NOT_GIVEN,
    EMPTY_READING,
    NO_APPLIED_IDENTITIES_ENTRY,
    NOT_WHAT_RESOLVING_GIVES,
    OF_A_RESOURCE_TWICE,
    read_resolutions,
)
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.conftest import VECTORS
from tests.iac.runtime_records import checked_evaluations, resolutions_of, with_resolutions

TRACKED = "iac/tracked_run_runtime_check"
ONE_PER_FILE = replace(RESOLUTION_FILES, limits=replace(RESOLUTION_FILES.limits, entries_per_file=1))


@pytest.fixture
def one_per_file(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reading_module, "RESOLUTION_FILES", ONE_PER_FILE)


class _OneAtATime(Mapping[str, bytes]):
    """Files given by digest, each a new copy of its bytes, that remember what was asked for and, each time one is
    asked for, how many holders the one asked for before it still has beyond this mapping."""

    def __init__(self, files: Mapping[str, bytes]) -> None:
        self._files = {key: bytearray(value) for key, value in files.items()}
        self.asked: list[str] = []
        self.still_held: list[int] = []
        self._previous: bytes | None = None

    def __getitem__(self, key: str) -> bytes:
        if self._previous is not None:
            self.still_held.append(sys.getrefcount(self._previous) - 2)
        self.asked.append(key)
        self._previous = bytes(self._files[key])
        return self._previous

    def __iter__(self) -> Iterator[str]:
        return iter(self._files)

    def __len__(self) -> int:
        return len(self._files)


class _Failing(Mapping[str, bytes]):
    """A mapping whose files cannot be opened."""

    def __getitem__(self, key: str) -> bytes:
        raise PermissionError(key)

    def __iter__(self) -> Iterator[str]:
        return iter(())

    def __len__(self) -> int:
        return 0


def _record(name: str = TRACKED) -> tuple[dict[str, Any], dict[str, bytes]]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / f"{name}.json").read_bytes())
    return document, dict(kept_files_of(name))


def _two_files(
    entries: list[RuntimeResolutionEntry] | None = None,
) -> tuple[dict[str, Any], dict[str, bytes], CAR, IacRuntimeCheck, KeptFiles]:
    """The tracked sample with its resolutions in two files of one entry each (use with ``one_per_file``)."""
    document, files = _record()
    document, files = with_resolutions(document, files, entries or resolutions_of(document, files), ONE_PER_FILE)
    car = CAR.model_validate(document)
    assert isinstance(car.change, IacRuntimeCheck)
    return document, files, car, car.change, reader_kept_files(document, files)


@pytest.mark.usefixtures("one_per_file")
def test_the_resolutions_of_two_files_are_read_in_the_order_of_all_the_files() -> None:
    _, _, car, change, kept = _two_files()
    assert [each.count for each in change.resolutions.files] == [1, 1]
    read = read_resolutions(car, change, kept)
    assert (read.files_read, read.problems) == ("complete", [])
    keys = [(each.identity.provider, each.identity.scheme, each.identity.value) for each in read.resolutions]
    assert len(keys) == 2 and keys == sorted(keys)


@pytest.mark.usefixtures("one_per_file")
def test_the_entries_name_the_run_and_the_time_the_units_applied_identities_document_binds_them() -> None:
    _, _, car, change, kept = _two_files()
    applied = next(entry for entry in change.applied_identities if entry.unit == car.unit)
    for each in read_resolutions(car, change, kept).resolutions:
        assert each.resolution.unit == car.unit
        assert (each.resolution.bound_by_run, each.resolution.bound_at) == (applied.bound_by_run, applied.bound_at)


@pytest.mark.usefixtures("one_per_file")
def test_a_file_not_given_among_two_is_named_not_given_with_its_name_in_the_register() -> None:
    document, _, car, change, kept = _two_files()
    given = {
        digest: data for digest, data in kept.resolution_files.items() if digest != change.resolutions.files[1].digest
    }
    read = read_resolutions(car, change, replace(kept, resolution_files=given))
    assert read.files_read == "some_not_given" and read.resolutions == []
    [(where, what)] = read.problems
    assert where == "change.resolutions.files.1" and what == ABSENT
    assert isinstance(what, FileNotGiven)
    assert (what.digest, what.ref_id) == (change.resolutions.files[1].digest, "runtime/resolutions/002.json")


@pytest.mark.usefixtures("one_per_file")
def test_a_file_changed_by_a_byte_is_refused_by_its_digest_and_not_called_not_given() -> None:
    _, _, car, change, kept = _two_files()
    digest = change.resolutions.files[0].digest
    changed = {**kept.resolution_files, digest: kept.resolution_files[digest] + b" "}
    read = read_resolutions(car, change, replace(kept, resolution_files=changed))
    assert read.files_read == "refused"
    assert read.problems == [("change.resolutions.files.0", NOT_THE_NAMED_FILE)]
    assert not any(isinstance(what, FileNotGiven) for _, what in read.problems)


@pytest.mark.usefixtures("one_per_file")
def test_an_address_in_two_files_is_refused() -> None:
    document, files = _record()
    first, second = resolutions_of(document, files)
    entries = [first, second.model_copy(update={"address": first.address})]
    _, _, car, change, kept = _two_files(entries)
    read = read_resolutions(car, change, kept)
    assert read.files_read == "refused"
    assert ("resolutions.1", OF_A_RESOURCE_TWICE) in read.problems


@pytest.mark.usefixtures("one_per_file")
def test_a_resource_the_applied_identities_do_not_bind_to_the_unit_is_refused() -> None:
    document, files = _record()
    first, second = resolutions_of(document, files)
    _, _, car, change, kept = _two_files(
        [first, second.model_copy(update={"address": "aws_db_instance.of_another_unit"})]
    )
    read = read_resolutions(car, change, kept)
    assert read.files_read == "refused"
    assert ("resolutions.1", NOT_WHAT_RESOLVING_GIVES) in read.problems


@pytest.mark.usefixtures("one_per_file")
def test_the_order_goes_on_across_files_so_files_listed_the_other_way_round_are_refused() -> None:
    _, _, car, change, kept = _two_files()
    swapped = change.resolutions.model_copy(update={"files": list(reversed(change.resolutions.files))})
    read = read_resolutions(car, change.model_copy(update={"resolutions": swapped}), kept)
    assert read.files_read == "refused" and read.problems


@pytest.mark.usefixtures("one_per_file")
def test_files_are_read_one_at_a_time_and_each_file_once() -> None:
    _, _, car, change, kept = _two_files()
    given = _OneAtATime(kept.resolution_files)
    assert read_resolutions(car, change, replace(kept, resolution_files=given)).files_read == "complete"
    assert given.asked == [each.digest for each in change.resolutions.files]
    assert given.still_held == [0]


@pytest.mark.usefixtures("one_per_file")
def test_an_evaluation_about_a_resource_of_the_second_file_is_accepted() -> None:
    _, _, car, change, kept = _two_files()
    checked = checked_evaluations(car, change, kept, IgnoreEvaluations())
    assert checked.problems == []


def test_an_error_other_than_a_missing_key_passes_through_the_reader() -> None:
    document, files = _record()
    car = CAR.model_validate(document)
    assert isinstance(car.change, IacRuntimeCheck)
    kept = reader_kept_files(document, files)
    with pytest.raises(PermissionError):
        read_resolutions(car, car.change, replace(kept, resolution_files=_Failing()))


def test_a_record_with_no_resolution_file_lists_none_and_reads_none() -> None:
    document, files = _record("iac/tracked_run_runtime_check_empty_reading")
    car = CAR.model_validate(document)
    assert isinstance(car.change, IacRuntimeCheck)
    read = read_resolutions(car, car.change, reader_kept_files(document, files))
    assert (read.files_read, read.problems, read.resolutions) == ("complete", [], [])
    assert resolution_file_path(car.unit, 1) not in files


@pytest.mark.usefixtures("one_per_file")
def test_an_entry_that_does_not_hold_makes_the_files_refused_even_beside_a_file_not_given() -> None:
    document, files = _record()
    first, second = resolutions_of(document, files)
    _, _, car, change, kept = _two_files([first.model_copy(update={"address": "aws_db_instance.not_bound"}), second])
    given = {
        digest: data for digest, data in kept.resolution_files.items() if digest != change.resolutions.files[1].digest
    }
    read = read_resolutions(car, change, replace(kept, resolution_files=given))
    assert read.files_read == "refused"
    assert ("resolutions.0", NOT_WHAT_RESOLVING_GIVES) in read.problems
    assert any(isinstance(what, FileNotGiven) for _, what in read.problems)


def test_resolutions_listed_beside_an_applied_identities_document_not_given_are_refused() -> None:
    document, files = _record()
    car = CAR.model_validate(document)
    assert isinstance(car.change, IacRuntimeCheck)
    kept = replace(reader_kept_files(document, files), identities={})
    read = read_resolutions(car, car.change, kept)
    assert read.files_read == "refused"
    assert read.problems == [("change.resolutions.files", APPLIED_IDENTITIES_NOT_GIVEN)]


def test_resolutions_listed_beside_an_applied_identities_document_of_another_unit_are_refused() -> None:
    document, files = _record()
    car = CAR.model_validate(document)
    assert isinstance(car.change, IacRuntimeCheck)
    kept = reader_kept_files(document, files)
    entry = next(each for each in car.change.applied_identities if each.unit == car.unit)
    other = next(each for each in car.change.applied_identities if each.unit != car.unit)
    swapped = {**kept.identities, entry.digest: kept.identities[other.digest]}
    read = read_resolutions(car, car.change, replace(kept, identities=swapped))
    assert (read.files_read, read.problems) == ("refused", [("change.resolutions.files", APPLIED_IDENTITIES_NOT_GIVEN)])


def test_resolutions_listed_beside_no_applied_identities_entry_of_the_unit_are_refused() -> None:
    document, files = _record()
    car = CAR.model_validate(document)
    assert isinstance(car.change, IacRuntimeCheck)
    change = car.change.model_copy(update={"applied_identities": []})
    read = read_resolutions(car, change, reader_kept_files(document, files))
    assert (read.files_read, read.problems) == ("refused", [("change.resolutions.files", NO_APPLIED_IDENTITIES_ENTRY)])


def test_resolutions_listed_beside_an_empty_reading_are_refused_with_a_message_about_the_reading() -> None:
    document, files = _record()
    car = CAR.model_validate(document)
    assert isinstance(car.change, IacRuntimeCheck)
    change = car.change.model_copy(update={"read_at": None})
    read = read_resolutions(car, change, reader_kept_files(document, files))
    assert (read.files_read, read.problems) == ("refused", [("change.resolutions.files", EMPTY_READING)])
    assert EMPTY_READING != NO_APPLIED_IDENTITIES_ENTRY
