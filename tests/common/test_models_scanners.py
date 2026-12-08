"""One list of scanners per change type, and every scanner some change type names in one list."""

from __future__ import annotations

import copy
import json
from typing import Any, get_args

import pytest
from pydantic import ValidationError

from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.scanner_run_details import ScannerRunDetails
from iltero_schemas.models.common.scanners import SCANNER_TOOLS, RecordedScannerRequirement, ScannerRequirement
from iltero_schemas.models.common.verdicts import stage_scanner_requirements
from iltero_schemas.models.iac.scanner_tools import IAC_SCANNER_TOOLS
from iltero_schemas.models.iac.stage_scanners import ScannerReport
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS
from iltero_schemas.models.image.vulnerability_scans import VulnerabilityScans
from tests.conftest import VECTORS
from tests.image.vulnerability_scan_records import scanned_build
from tests.records import PROJECT_CONFIG, set_path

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


PLAN_SCANNERS = "stages.plan.scanners"
LOCAL_SCANNED = "iac/local_run_scanned_project_required.json"


def _group(source: str, tool: str = "checkov") -> dict[str, Any]:
    return {"any_of": [tool], "source": source}


def _record(name: str, edits: dict[str, Any] | None = None) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / name).read_text(encoding="utf-8"))
    for path, value in (edits or {}).items():
        set_path(document, path, value)
    return document


def _scans_document() -> dict[str, Any]:
    """The vulnerability scans of an image build record of a run the tool opened, as a document."""
    change = scanned_build(tracked=False).change
    assert isinstance(change, ImageBuild)
    assert change.vulnerability_scans is not None
    document: dict[str, Any] = copy.deepcopy(change.vulnerability_scans.model_dump(mode="json"))
    return document


def test_a_recorded_scanner_requirement_names_where_it_came_from_and_a_served_one_does_not() -> None:
    with pytest.raises(ValidationError, match="source"):
        RecordedScannerRequirement.model_validate({"any_of": ["checkov"]})
    with pytest.raises(ValidationError, match="source"):
        RecordedScannerRequirement.model_validate({"any_of": ["checkov"], "source": "somewhere"})
    with pytest.raises(ValidationError, match="source"):
        ScannerRequirement.model_validate({"any_of": ["checkov"], "source": "server"})


def test_a_scanner_requirement_from_the_command_line_names_exactly_one_scanner() -> None:
    with pytest.raises(ValidationError, match="from the command line names exactly one scanner"):
        RecordedScannerRequirement.model_validate({"any_of": ["checkov", "trivy"], "source": "command_line"})
    RecordedScannerRequirement.model_validate({"any_of": ["checkov", "trivy"], "source": "project_file"})
    RecordedScannerRequirement.model_validate({"any_of": ["checkov"], "source": "command_line"})


def test_a_scanner_requirement_read_from_the_project_file_names_the_file() -> None:
    document = _record(LOCAL_SCANNED, {"stages.plan.scanners.scanner_requirements_declared_in": None})
    with pytest.raises(ValidationError, match="names that file in scanner_requirements_declared_in"):
        CAR.model_validate(document)


def test_a_stage_may_name_the_file_it_read_when_the_file_declares_no_scanner_requirement() -> None:
    document = _record(
        "iac/local_run_scanned.json", {"stages.plan.scanners.scanner_requirements_declared_in": PROJECT_CONFIG}
    )
    CAR.model_validate(document)


def test_a_stage_may_name_a_project_file_at_another_path() -> None:
    other = {**PROJECT_CONFIG, "path": "other/config.yml"}
    CAR.model_validate(_record(LOCAL_SCANNED, {"stages.plan.scanners.scanner_requirements_declared_in": other}))


def test_an_image_build_or_scan_stage_takes_no_scanner_requirement_from_the_command_line() -> None:
    document = _scans_document()
    document["scanner_requirements"] = [_group("command_line", "grype")]
    with pytest.raises(ValidationError, match="takes no scanner requirement from the command line"):
        VulnerabilityScans.model_validate(document)


def test_an_image_build_or_scan_stage_may_read_its_scanner_requirements_from_the_project_file() -> None:
    document = _scans_document()
    document["scanner_requirements"] = [_group("project_file", "grype")]
    document["scanner_requirements_declared_in"] = PROJECT_CONFIG
    VulnerabilityScans.model_validate(document)


def test_the_groups_a_stage_requires_are_its_scanners_whatever_their_source() -> None:
    stages = CAR.model_validate(_record(LOCAL_SCANNED)).stages
    (stage,) = (record for key, record in stages.items() if key.value == "plan")
    assert stage_scanner_requirements(stage) == (frozenset({"checkov"}),)
