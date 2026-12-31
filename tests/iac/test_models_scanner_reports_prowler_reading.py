"""What a Prowler report says it covered: when, which accounts and regions, and which resources; and the check of that
against the accounts and regions an environment allows."""

from __future__ import annotations

import copy
import json
import re
from typing import Any

import pytest

from iltero_schemas.models.iac.scanner_reports.common import ReportError
from iltero_schemas.models.iac.scanner_reports.prowler import MAX_TIME, read_prowler
from iltero_schemas.models.iac.scanner_reports.prowler_reading import (
    ProwlerReading,
    prowler_reading,
)
from iltero_schemas.models.providers.aws import MAX_ACCOUNTS
from iltero_schemas.vectors.prowler_report_cases import MAPPED_CHECKS, case_report, source_of
from tests.conftest import VECTORS

FOLDER = VECTORS / "scanner_reports" / "iac" / "prowler"
REPORT: Any = json.loads((FOLDER / "report.json").read_bytes())
CASES: dict[str, dict[str, Any]] = {
    case["name"]: case for case in json.loads((FOLDER / "cases.json").read_text(encoding="utf-8"))
}
READING = ProwlerReading.model_validate_json((FOLDER / "reading.json").read_bytes())


def test_the_captured_report_reads_into_the_reading_vector() -> None:
    assert prowler_reading(REPORT, MAPPED_CHECKS) == READING
    assert READING.read_at == "2026-12-04T21:06:49Z"
    assert (READING.covers.provider, READING.covers.regions) == ("aws", ["us-east-1"])
    assert READING.resource_identifiers == sorted(finding["resources"][0]["uid"] for finding in REPORT)


def test_a_report_with_no_finding_reads_at_no_time_and_covers_nothing() -> None:
    reading = prowler_reading([], MAPPED_CHECKS)
    assert (reading.read_at, reading.covers.accounts, reading.covers.regions, reading.resource_identifiers) == (
        None,
        [],
        [],
        [],
    )


def test_a_finding_about_an_account_covers_it_and_names_no_resource() -> None:
    reading = prowler_reading(case_report(CASES["a_finding_about_an_account"]), MAPPED_CHECKS)
    assert reading.covers == READING.covers
    assert len(reading.resource_identifiers) == 2


def test_a_finding_that_names_no_account_adds_nothing_to_what_is_covered_or_named() -> None:
    reading = prowler_reading(case_report(CASES["a_finding_that_names_no_account"]), MAPPED_CHECKS)
    assert len(reading.resource_identifiers) == 2 and reading.covers == READING.covers


def test_a_finding_of_a_check_the_mapping_does_not_name_names_no_resource_and_covers_nothing() -> None:
    reading = prowler_reading(case_report(CASES["a_finding_of_a_check_the_mapping_does_not_name"]), MAPPED_CHECKS)
    assert reading.resource_identifiers == [arn for arn in READING.resource_identifiers if not arn.endswith("passes")]
    assert prowler_reading(REPORT, []).covers.accounts == [] and prowler_reading(REPORT, []).resource_identifiers == []


# The reports whose observations are refused and whose reading is not: no finding names no version, and one check
# twice for one resource is a fault of the observations, which a reading does not hold.
ONLY_THE_OBSERVATIONS_ARE_REFUSED = {"a_report_with_no_finding", "one_check_twice_for_one_resource"}


def test_a_reading_is_refused_for_every_report_whose_observations_are_but_two() -> None:
    refused_observations = {name for name, case in CASES.items() if case["observations_refused"] is not None}
    refused_readings = {name for name, case in CASES.items() if case["reading_refused"] is not None}
    assert refused_observations - refused_readings == ONLY_THE_OBSERVATIONS_ARE_REFUSED
    assert refused_readings <= refused_observations


def test_a_time_is_given_as_a_utc_timestamp_up_to_the_last_second_of_the_year_9999() -> None:
    report = copy.deepcopy(REPORT)
    for finding in report:
        finding["time"] = MAX_TIME
    assert prowler_reading(report, MAPPED_CHECKS).read_at == "9999-12-31T23:59:59Z"
    for finding in report:
        finding["time"] = 0
    assert prowler_reading(report, MAPPED_CHECKS).read_at == "1970-01-01T00:00:00Z"


@pytest.mark.parametrize("name", [name for name, case in CASES.items() if case["reading_refused"] is not None])
def test_a_report_the_reader_refuses_has_no_reading(name: str) -> None:
    with pytest.raises(ReportError, match=re.escape(CASES[name]["reading_refused"])):
        prowler_reading(case_report(CASES[name]), CASES[name]["mapped_checks"])


def _words(number: int) -> str:
    """A different lowercase word for each number: a, b, ... z, ba, bb ..."""
    letters = ""
    while True:
        number, rest = divmod(number, 26)
        letters = chr(97 + rest) + letters
        if number == 0:
            return letters


def _report_of_places(count: int) -> list[dict[str, Any]]:
    """A report with a finding for each of ``count`` different accounts and regions, each with a resource of its own."""
    report = []
    for number in range(count):
        account, region = f"{number:012d}", f"us-{_words(number)}-1"
        finding = copy.deepcopy(REPORT[0])
        finding["cloud"]["account"]["uid"] = account
        finding["resources"][0].update(
            region=region, uid=":".join(["arn", "aws", "rds", region, account, f"db:r{number}"])
        )
        report.append(finding)
    return report


def test_a_report_naming_more_than_the_most_accounts_and_regions_a_reading_holds_is_refused() -> None:
    assert len(prowler_reading(_report_of_places(MAX_ACCOUNTS), MAPPED_CHECKS).covers.accounts) == MAX_ACCOUNTS
    report = _report_of_places(MAX_ACCOUNTS + 1)
    for refuse in (
        lambda: prowler_reading(report, MAPPED_CHECKS),
        lambda: read_prowler(report, MAPPED_CHECKS, source_of(report, MAPPED_CHECKS)),
    ):
        with pytest.raises(ReportError, match="more than 1024 accounts or regions"):
            refuse()


def test_a_finding_of_another_cloud_adds_nothing_to_what_is_covered_or_named() -> None:
    reading = prowler_reading(case_report(CASES["a_finding_of_another_cloud"]), MAPPED_CHECKS)
    assert reading.resource_identifiers == [arn for arn in READING.resource_identifiers if not arn.endswith("passes")]
