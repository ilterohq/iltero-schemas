"""One list of scanners per change type, and every scanner some change type names in one list."""

from __future__ import annotations

from typing import get_args

from iltero_schemas.models.common.scanner_run_details import ScannerRunDetails
from iltero_schemas.models.common.scanners import SCANNER_TOOLS, ScannerRequirement
from iltero_schemas.models.iac.scanner_tools import IAC_SCANNER_TOOLS
from iltero_schemas.models.iac.stage_scanners import ScannerReport
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS

RUN_DETAILS_FIELDS = [
    "tool",
    "tool_version",
    "ran_by",
    "scanner_digest",
    "scanner_platform",
    "python_version",
    "outbound_network",
    "configuration_digest",
]


def test_the_scanners_of_each_change_type() -> None:
    assert IAC_SCANNER_TOOLS == ("checkov", "prowler", "trivy")
    assert IMAGE_SCANNER_TOOLS == ("grype", "trivy")


def test_every_scanner_is_one_some_change_type_names_each_once_sorted() -> None:
    assert (
        SCANNER_TOOLS
        == tuple(sorted(set(IAC_SCANNER_TOOLS) | set(IMAGE_SCANNER_TOOLS)))
        == (
            "checkov",
            "grype",
            "prowler",
            "trivy",
        )
    )


def test_a_scanner_requirement_may_name_every_scanner_of_every_change_type() -> None:
    (member,) = get_args(ScannerRequirement.model_fields["any_of"].annotation)
    assert sorted(get_args(member)) == list(SCANNER_TOOLS)
    assert ScannerRequirement.model_validate({"any_of": list(SCANNER_TOOLS)}).any_of == list(SCANNER_TOOLS)


def test_scanner_run_details_name_the_scanner_who_ran_it_and_what_ran_where() -> None:
    assert list(ScannerRunDetails.model_fields) == RUN_DETAILS_FIELDS


def test_a_scanner_report_names_its_run_by_the_one_run_details_shape_in_the_same_order() -> None:
    assert issubclass(ScannerReport, ScannerRunDetails)
    assert list(ScannerReport.model_fields)[: len(RUN_DETAILS_FIELDS)] == RUN_DETAILS_FIELDS
