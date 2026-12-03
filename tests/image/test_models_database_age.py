"""The age of a vulnerability database: whole days rounded down, to the nanosecond, older only when strictly greater."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.models.image.database_age import (
    OldestDatabase,
    ScanDatabases,
    database_age_days,
    database_age_reasons,
    oldest_counted_database_age,
    scan_age_days,
)
from iltero_schemas.models.image.vulnerability_scans import BuildTimeNotStated, VulnerabilityDatabase
from tests.conftest import VECTORS

BUILT = "2026-11-25T19:00:05.492170927Z"
SCAN_AGE_CASES: list[dict[str, Any]] = json.loads(
    (VECTORS / "scan_run_choice" / "cases.json").read_text(encoding="utf-8")
)["scan_age_cases"]


@pytest.mark.parametrize(
    ("reference_time", "days"),
    [
        ("2026-11-25T19:00:05.492170927Z", 0),
        ("2026-11-27T19:00:05.492170926Z", 1),
        ("2026-11-27T19:00:05.492170927Z", 2),
        ("2026-11-28T19:00:05.49217Z", 2),
    ],
)
def test_the_age_is_whole_days_rounded_down_to_the_nanosecond(reference_time: str, days: int) -> None:
    assert database_age_days(BUILT, reference_time) == days


def test_a_database_whose_build_time_is_after_the_reference_time_has_no_age() -> None:
    assert database_age_days(BUILT, "2026-11-25T19:00:05.492170926Z") is None


def test_a_database_as_old_as_the_limit_is_within_it_and_one_older_is_not() -> None:
    assert database_age_reasons([BUILT], "2026-11-27T19:00:05.492170927Z", 2, reference_time_after_the_scans=True) == []
    assert database_age_reasons([BUILT], "2026-11-27T19:00:05.492170927Z", 1, reference_time_after_the_scans=True) == [
        "vulnerability_database_older_than_limit"
    ]


def test_the_oldest_database_decides() -> None:
    assert database_age_reasons(
        [BUILT, "2026-11-20T00:00:00Z"], "2026-11-26T00:00:00Z", 3, reference_time_after_the_scans=True
    ) == ["vulnerability_database_older_than_limit"]


def test_the_gaps_are_given_in_their_order() -> None:
    reasons = database_age_reasons([None, BUILT], "2026-11-25T00:00:00Z", None, reference_time_after_the_scans=True)
    assert reasons == [
        "vulnerability_database_build_time_not_stated",
        "vulnerability_database_build_time_after_reference_time",
        "vulnerability_database_age_limit_not_set",
    ]


def test_a_database_newer_than_a_reference_time_taken_before_the_scans_is_no_gap_and_is_zero_days_old() -> None:
    before = "2026-11-25T00:00:00Z"
    assert database_age_reasons([BUILT], before, 1, reference_time_after_the_scans=False) == []
    assert database_age_reasons([BUILT], before, 1, reference_time_after_the_scans=True) == [
        "vulnerability_database_build_time_after_reference_time"
    ]


def test_no_limit_set_is_a_gap_whatever_the_age() -> None:
    assert database_age_reasons([BUILT], "2026-11-26T00:00:00Z", None, reference_time_after_the_scans=True) == [
        "vulnerability_database_age_limit_not_set"
    ]


def test_a_scan_with_no_database_or_a_limit_that_is_not_positive_is_refused() -> None:
    with pytest.raises(ValueError, match="at least one vulnerability database"):
        database_age_reasons([], "2026-11-26T00:00:00Z", 1, reference_time_after_the_scans=True)
    with pytest.raises(ValueError, match="positive number of days"):
        database_age_reasons([BUILT], "2026-11-26T00:00:00Z", 0, reference_time_after_the_scans=True)


AT = "2026-11-30T00:00:00Z"
NOT_STATED = BuildTimeNotStated.model_validate(
    {"__unknown": True, "reason": "vulnerability_database_build_time_not_stated"}
)


def _database(role: str, built: str | BuildTimeNotStated) -> VulnerabilityDatabase:
    return VulnerabilityDatabase.model_validate(
        {
            "database": role,
            "registry": None,
            "digest": None,
            "size_bytes": None,
            "schema_version": None,
            "built": built,
            "metadata_evidence_ref": None,
        }
    )


def _trivy(built: str | BuildTimeNotStated, java: str | BuildTimeNotStated, *, found_java: bool) -> ScanDatabases:
    databases = [_database("vulnerability_database", built), _database("java_database", java)]
    return ScanDatabases("trivy", databases, found_java)


def _grype(built: str) -> ScanDatabases:
    return ScanDatabases("grype", [_database("vulnerability_database", built)], False)


def test_the_oldest_counted_database_names_its_scanner_role_and_age() -> None:
    scans = [_grype("2026-11-28T00:00:00Z"), _trivy("2026-11-29T00:00:00Z", "2026-11-25T00:00:00Z", found_java=True)]
    assert oldest_counted_database_age(scans, AT, reference_time_after_the_scans=True) == OldestDatabase(
        "trivy", "java_database", 5
    )


def test_a_java_database_counts_only_when_trivy_found_java_packages() -> None:
    scans = [_trivy("2026-11-29T00:00:00Z", "2026-11-01T00:00:00Z", found_java=False)]
    assert oldest_counted_database_age(scans, AT, reference_time_after_the_scans=True) == OldestDatabase(
        "trivy", "vulnerability_database", 1
    )


def test_a_java_database_with_no_stated_build_time_does_not_count() -> None:
    scans = [_trivy("2026-11-29T00:00:00Z", NOT_STATED, found_java=True)]
    assert oldest_counted_database_age(scans, AT, reference_time_after_the_scans=True) == OldestDatabase(
        "trivy", "vulnerability_database", 1
    )


def test_a_counted_database_of_unknown_age_leaves_no_oldest() -> None:
    assert (
        oldest_counted_database_age(
            [_grype("2026-11-29T00:00:00Z"), _trivy(NOT_STATED, NOT_STATED, found_java=False)],
            AT,
            reference_time_after_the_scans=True,
        )
        is None
    )
    assert (
        oldest_counted_database_age([_grype("2026-12-01T00:00:00Z")], AT, reference_time_after_the_scans=True) is None
    )


def test_a_database_newer_than_a_reference_time_taken_before_the_scans_is_zero_days_old() -> None:
    scans = [_grype("2026-12-01T00:00:00Z")]
    before = "2026-11-30T00:00:00Z"
    assert oldest_counted_database_age(scans, before, reference_time_after_the_scans=False) == OldestDatabase(
        "grype", "vulnerability_database", 0
    )
    assert oldest_counted_database_age(scans, before, reference_time_after_the_scans=True) is None


def test_scans_that_used_no_database_leave_no_oldest() -> None:
    assert oldest_counted_database_age([], AT, reference_time_after_the_scans=True) is None
    assert (
        oldest_counted_database_age([ScanDatabases("trivy", [], False)], AT, reference_time_after_the_scans=True)
        is None
    )


def test_on_a_tie_the_first_database_in_record_order_is_the_oldest() -> None:
    scans = [_grype("2026-11-28T00:00:00Z"), _trivy("2026-11-28T00:00:00Z", NOT_STATED, found_java=False)]
    assert oldest_counted_database_age(scans, AT, reference_time_after_the_scans=True) == OldestDatabase(
        "grype", "vulnerability_database", 2
    )


@pytest.mark.parametrize("case", SCAN_AGE_CASES, ids=lambda case: case["name"])
def test_the_age_of_a_scan_is_whole_days_rounded_down_to_the_nanosecond(case: dict[str, Any]) -> None:
    assert scan_age_days(case["scanned_at"], case["reference_time"]) == case["age_days"]


def test_a_scan_and_a_database_have_the_same_age_when_made_at_the_same_time() -> None:
    made, reference = "2026-11-25T19:00:05.492170927Z", "2026-11-27T19:00:05.492170927Z"
    assert scan_age_days(made, reference) == database_age_days(made, reference) == 2
