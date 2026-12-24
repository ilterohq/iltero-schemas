"""A packaged record names where the package keeps each file, and with the paths it held before, gives back the record
it was packaged from, whose digest a run statement names."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.canonical import digest, digest_of
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.member_paths import check_uploaded_paths
from iltero_schemas.statement import (
    PackagedRecordError,
    package_record,
    record_path_fields,
    unpackaged_record,
    unpackaged_record_digest,
)
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.vector_run_statements import PACKAGED_RECORD, UNPACKAGED_RECORD
from tests.common.test_packaged_records import PACKAGED_PATH_FIELDS, packaged
from tests.conftest import VECTORS, documents

# A packaged record cites the package's paths, so it is read without the checks of a record as uploaded.
PACKAGED = {SKIP_INTEGRITY_CHECKS: True}


def _document(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / name).read_text(encoding="utf-8"))
    return document


def _moved(name: str) -> dict[str, str]:
    """Where the test packager keeps each file of the record vector ``name``, by the path the record names."""
    document = _document(name)
    packaged_document, _ = packaged(document, kept_files_of(name.removesuffix(".json")))
    before, after = (CAR.model_validate(d, context=PACKAGED) for d in (document, packaged_document))
    # Each register lists its entries in order of its own paths, so an entry is at another place in each: it is found by
    # its name.
    packaged_path = {ref.ref_id: ref.path for ref in after.evidence_refs}
    moved = {ref.path: packaged_path[ref.ref_id] for ref in before.evidence_refs}
    fields_before, fields_after = record_path_fields(before), record_path_fields(after)
    moved.update(
        {fields_before[pointer]: fields_after[pointer] for pointer in fields_before if "evidence_refs" not in pointer}
    )
    return moved


def test_the_path_fields_are_every_field_a_record_package_rewrites() -> None:
    """Over every record vector, the path fields name each field the record model holds a path inside the record's
    directory in."""
    names = {
        pointer.split("/")[-1]
        for path in documents("records")
        for pointer in record_path_fields(
            CAR.model_validate(json.loads(path.read_text(encoding="utf-8")), context=PACKAGED)
        )
    }
    assert names == {field.split(".")[-1] for field in PACKAGED_PATH_FIELDS}


def test_packaging_a_record_gives_the_packaged_record_the_cli_writes_and_the_paths_before() -> None:
    car = CAR.model_validate(_document(UNPACKAGED_RECORD))
    result = package_record(car, _moved(UNPACKAGED_RECORD))
    assert digest_of(result.record.model_dump(mode="json", by_alias=True)) == digest_of(_document(PACKAGED_RECORD))
    assert set(result.unpackaged_paths) == set(record_path_fields(result.record))
    assert sorted(result.unpackaged_paths.values()) == sorted(record_path_fields(car).values())


def test_the_packaged_record_with_its_paths_before_is_the_record_it_was_packaged_from() -> None:
    car = CAR.model_validate(_document(UNPACKAGED_RECORD))
    result = package_record(car, _moved(UNPACKAGED_RECORD))
    assert unpackaged_record(result.record, result.unpackaged_paths) == car
    raw = (VECTORS / "records" / UNPACKAGED_RECORD).read_bytes()
    assert unpackaged_record_digest(result.record, result.unpackaged_paths) == digest(raw)


def test_a_record_is_not_packaged_without_a_place_for_every_file() -> None:
    car = CAR.model_validate(_document(UNPACKAGED_RECORD))
    moved = _moved(UNPACKAGED_RECORD)
    moved.pop(next(iter(moved)))
    with pytest.raises(PackagedRecordError, match="no place in the package"):
        package_record(car, moved)


def test_paths_that_are_not_exactly_the_packaged_records_path_fields_are_refused() -> None:
    car = CAR.model_validate(_document(UNPACKAGED_RECORD))
    result = package_record(car, _moved(UNPACKAGED_RECORD))
    fewer = dict(result.unpackaged_paths)
    fewer.pop(next(iter(fewer)))
    more = {**result.unpackaged_paths, "/unit": "root"}
    for paths in (fewer, more):
        with pytest.raises(PackagedRecordError, match="not exactly those of the record's path fields"):
            unpackaged_record(result.record, paths)


def test_a_path_that_makes_no_record_is_refused() -> None:
    car = CAR.model_validate(_document(UNPACKAGED_RECORD))
    result = package_record(car, _moved(UNPACKAGED_RECORD))
    broken = {pointer: "../outside" for pointer in result.unpackaged_paths}
    with pytest.raises(PackagedRecordError, match="is not a record"):
        unpackaged_record(result.record, broken)


def test_the_record_a_packaged_record_was_packaged_from_cites_only_files_in_its_own_unit_folder() -> None:
    car = CAR.model_validate(_document(UNPACKAGED_RECORD))
    result = package_record(car, _moved(UNPACKAGED_RECORD))
    check_uploaded_paths(unpackaged_record(result.record, result.unpackaged_paths))
