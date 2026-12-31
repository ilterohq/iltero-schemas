"""The tables through which shared code reads a tool's plan and a scanner's report of the deployed resources."""

from __future__ import annotations

from typing import Any, get_type_hints

import pytest

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.iac import postponed_checks, scanner_report_evidence, scanner_scope
from iltero_schemas.models.iac.scanner_reports.deployed_resources_reading import DeployedResourcesReading
from iltero_schemas.models.iac.scanner_reports.readers import TOOL_READINGS
from iltero_schemas.models.iac.tool_names import IAC_TOOLS
from iltero_schemas.models.iac.tools.variants import PLAN_READERS, PlanReader
from tests.iac.test_models_postponed_checks import POSTPONED, _files, _kept, _starters
from tests.iac.test_models_scanner_results import SCANNED, kept_files

# The members every reading of the deployed resources gives, as the protocol declares them.
MEMBERS = {name for name, member in vars(DeployedResourcesReading).items() if isinstance(member, property)}


def test_there_is_one_plan_reader_for_each_tool() -> None:
    assert set(PLAN_READERS) == set(IAC_TOOLS)


@pytest.mark.parametrize("scanner", sorted(TOOL_READINGS))
def test_every_scanner_of_the_deployed_resources_gives_a_reading_shared_code_can_read(scanner: str) -> None:
    reading = get_type_hints(TOOL_READINGS[scanner])["return"]
    assert MEMBERS == {"read_at", "covers", "resource_identifiers"}
    assert MEMBERS <= set(reading.model_fields)


class ReaderCalledError(Exception):
    """Raised by the reader that stands in for a tool's own, to show it was called."""


def _stand_in(*_: Any) -> Any:
    raise ReaderCalledError


@pytest.fixture
def replaced_reader(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every reader of a Terraform plan replaced by one that only shows it was called."""
    readers = {"terraform": PlanReader(_stand_in, _stand_in, _stand_in, _stand_in)}
    for module in (postponed_checks, scanner_report_evidence, scanner_scope):
        monkeypatch.setattr(module, "PLAN_READERS", readers)


@pytest.mark.usefixtures("replaced_reader")
def test_the_scope_of_a_plan_is_read_by_its_tools_reader() -> None:
    with pytest.raises(ReaderCalledError):
        scanner_scope.plan_scope_of_tool("terraform", {"resource_changes": []}, frozenset())


@pytest.mark.usefixtures("replaced_reader")
def test_a_reports_observations_are_read_against_the_plan_by_its_tools_reader() -> None:
    car = CAR.model_validate(SCANNED)
    scanners = car.stages[Stage.PLAN].scanners
    assert scanners is not None
    files = KeptFiles(**kept_files(SCANNED))
    register = frozenset(files.plans)
    with pytest.raises(ReaderCalledError):
        scanner_report_evidence.observations_problem_of_tool("terraform", scanners.reports[0], files, register)


@pytest.mark.usefixtures("replaced_reader")
def test_postponed_checks_are_read_by_the_reader_of_the_tool_the_record_names() -> None:
    car = CAR.model_validate(POSTPONED)
    with pytest.raises(ReaderCalledError):
        postponed_checks.postponed_check_problems(car, _files(car, _kept(True), _starters()))
