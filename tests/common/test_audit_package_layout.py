"""The audit package layout names only the files the contract defines, and reuses the names it already has."""

from __future__ import annotations

import pytest

from iltero_schemas.audit_package import (
    OTHER_RECORDS_FOLDER,
    RECORD_FILE_NAME,
    RUN_LISTS_FOLDER,
    RUN_STATEMENT_FILE_NAME,
    RUNS_FOLDER,
    STATEMENT_FILE_NAME,
    digest_named_by_other_record_file,
    other_record_path,
    record_path,
    run_list_path,
    run_statement_path,
)
from iltero_schemas.models.common.audit_package import MAX_AUDIT_PACKAGE_PATH_BYTES, PackageFile
from iltero_schemas.models.common.audit_package import STATEMENT_FILE_NAME as MODEL_STATEMENT_FILE_NAME
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.member_paths import check_uploaded_paths
from iltero_schemas.statement import RUN_STATEMENT_FILE_NAME as STATEMENT_PACKAGE_FILE_NAME
from iltero_schemas.vectors.audit_package_run_inputs import sample_record

RUN_ID = "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43"


def test_the_statement_is_kept_under_its_name() -> None:
    assert STATEMENT_FILE_NAME == "audit-package-statement.json"
    assert STATEMENT_FILE_NAME is MODEL_STATEMENT_FILE_NAME


def test_a_run_statement_keeps_the_name_it_has_beside_a_record_package() -> None:
    assert RUN_STATEMENT_FILE_NAME is STATEMENT_PACKAGE_FILE_NAME


def test_a_run_statement_is_kept_in_the_folder_of_its_run() -> None:
    assert RUNS_FOLDER == "runs"
    assert run_statement_path(RUN_ID) == f"runs/{RUN_ID}/run-statement.json"


def test_a_record_is_kept_in_the_folder_of_its_unit() -> None:
    assert RECORD_FILE_NAME == "car.json"
    assert record_path(RUN_ID, "network") == f"runs/{RUN_ID}/units/network/car.json"


def test_a_run_list_is_kept_under_the_month_it_is_for() -> None:
    assert RUN_LISTS_FOLDER == "run-lists"
    assert run_list_path("2026-10-01T00:00:00Z") == "run-lists/2026-10.json"
    assert run_list_path("2027-01-01T00:00:00Z") == "run-lists/2027-01.json"


def test_every_other_accepted_record_of_a_unit_is_kept_in_a_file_named_by_its_digest() -> None:
    digest = "sha256:" + "ab" * 32
    assert OTHER_RECORDS_FOLDER == "other-records"
    assert other_record_path(RUN_ID, "network", digest) == f"runs/{RUN_ID}/other-records/network/{'ab' * 32}.json"
    assert digest_named_by_other_record_file(f"{'ab' * 32}.json") == digest


@pytest.mark.parametrize("digest", ["sha256:" + "A" * 64, "sha256:" + "a" * 63, "sha512:" + "a" * 64, "a" * 64])
def test_a_digest_that_is_not_sha256_and_64_lowercase_hex_digits_names_no_other_record_file(digest: str) -> None:
    with pytest.raises(RuntimeError, match="64 lowercase hex digits"):
        other_record_path(RUN_ID, "network", digest)


@pytest.mark.parametrize(
    "name", [f"{'A' * 64}.json", f"{'a' * 63}.json", f"{'a' * 64}.txt", f"{'a' * 64}.json.x", "car.json"]
)
def test_a_file_name_that_is_not_64_lowercase_hex_digits_and_json_names_no_digest(name: str) -> None:
    assert digest_named_by_other_record_file(name) is None


def test_the_path_of_an_other_record_of_the_longest_unit_name_is_a_valid_listed_path() -> None:
    unit = "u" * 64
    path = other_record_path(RUN_ID, unit, "sha256:" + "f" * 64)
    assert len(path) < MAX_AUDIT_PACKAGE_PATH_BYTES
    listed = PackageFile.model_validate({"name": path, "digest": {"sha256": "0" * 64}, "annotations": {"size": 0}})
    assert listed.name == path


def test_a_record_cannot_cite_a_file_in_the_other_records_folder() -> None:
    document = sample_record().model_dump(mode="json", by_alias=True)
    document["evidence_refs"][0]["path"] = f"{OTHER_RECORDS_FOLDER}/root/{'a' * 64}.json"
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    with pytest.raises(ValueError, match="a record cites only paths that start 'units/root/'"):
        check_uploaded_paths(car)
