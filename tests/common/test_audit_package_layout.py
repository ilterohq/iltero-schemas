"""The audit package layout names only the files the contract defines, and reuses the names it already has."""

from __future__ import annotations

from iltero_schemas.audit_package import (
    RECORD_FILE_NAME,
    RUN_LISTS_FOLDER,
    RUN_STATEMENT_FILE_NAME,
    RUNS_FOLDER,
    STATEMENT_FILE_NAME,
    record_path,
    run_list_path,
    run_statement_path,
)
from iltero_schemas.models.common.audit_package import STATEMENT_FILE_NAME as MODEL_STATEMENT_FILE_NAME
from iltero_schemas.statement import RUN_STATEMENT_FILE_NAME as STATEMENT_PACKAGE_FILE_NAME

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
