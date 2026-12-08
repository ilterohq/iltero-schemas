"""A change made with an IaC tool (infrastructure as code) names only the scanners of its change type: Checkov and
Trivy."""

from __future__ import annotations

import copy
import dataclasses
import json
from typing import Any, get_args

import pytest
from pydantic import TypeAdapter, ValidationError

from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.change_type import IAC_CHANGE_ACTIVITY
from iltero_schemas.models.common.server_held_parts import ENGINES, Engine
from iltero_schemas.models.iac import scanner_results
from iltero_schemas.models.iac.scanner_check_mapping import ScannerChecks
from iltero_schemas.models.iac.scanner_evaluator import ScannerEvaluator
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.scanner_tools import IAC_SCANNER_TOOLS
from iltero_schemas.models.iac.stage_scanners import ScannerReport
from iltero_schemas.scanners.common.pin import SCANNER_PIN
from iltero_schemas.scanners.iac.runs import IAC_SCANNER_RUNS
from tests.conftest import VECTORS
from tests.records import PROJECT_CONFIG, SCANNERS

SCANNED: dict[str, Any] = json.loads(
    (VECTORS / "records" / "iac" / "local_run_scanned.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize(
    "annotation",
    [
        ScannerChecks.model_fields["tool"].annotation,
        ScannerEvaluator.model_fields["engine"].annotation,
        ScannerReport.model_fields["tool"].annotation,
        ScannerObservations.model_fields["tool"].annotation,
    ],
    ids=["scanner_checks_tool", "scanner_evaluator_engine", "scanner_report_tool", "scanner_observations_tool"],
)
def test_each_scanner_field_of_an_iac_change_names_only_the_iac_scanners(annotation: object) -> None:
    assert get_args(annotation) == IAC_SCANNER_TOOLS


def test_a_scanner_report_of_an_iac_change_refuses_an_image_scanner() -> None:
    report = {**copy.deepcopy(SCANNERS["reports"][0]), "tool": "grype"}
    with pytest.raises(ValidationError, match="tool"):
        ScannerReport.model_validate(report)


def test_an_earlier_evaluation_names_only_the_engines_of_an_iac_change() -> None:
    assert ENGINES == ("opa", "none", *IAC_SCANNER_TOOLS)
    with pytest.raises(ValidationError):
        TypeAdapter(Engine).validate_python("grype")


def test_the_pinned_releases_and_runs_are_those_of_the_iac_scanners() -> None:
    for tool in IAC_SCANNER_RUNS:
        assert SCANNER_PIN.version(tool)
    assert set(IAC_SCANNER_RUNS) == set(ACTIVITIES[IAC_CHANGE_ACTIVITY].scanner_tools)


def test_an_iac_change_declares_its_scanners_and_the_stages_that_keep_and_decide_by_them() -> None:
    activity = ACTIVITIES[IAC_CHANGE_ACTIVITY]
    assert activity.scanner_tools == frozenset({"checkov", "trivy"})
    assert activity.stages_that_keep_scanner_reports == activity.stages_whose_checks_scanner_results_decide


def test_a_stage_of_an_iac_change_requires_no_scanner_of_another_change_type() -> None:
    record = copy.deepcopy(SCANNED)
    record["stages"]["plan"]["scanners"]["scanner_requirements"] = [
        {"any_of": ["checkov", "grype"], "source": "project_file"}
    ]
    record["stages"]["plan"]["scanners"]["scanner_requirements_declared_in"] = PROJECT_CONFIG
    message = (
        "the scanner requirements of the plan stage of an iac_change record may name only scanners of its activity: "
        "checkov, trivy"
    )
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True})


def test_only_a_stage_whose_checks_scanner_results_decide_keeps_the_scanners_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    keeps_only = dataclasses.replace(
        ACTIVITIES[IAC_CHANGE_ACTIVITY],
        stages_that_keep_scanner_reports=frozenset({Stage.PLAN}),
        stages_whose_checks_scanner_results_decide=frozenset(),
    )
    monkeypatch.setattr(scanner_results, "ACTIVITIES", {**ACTIVITIES, IAC_CHANGE_ACTIVITY: keeps_only})
    with pytest.raises(ValidationError, match="the plan stage of an iac_change record keeps no scanner report"):
        CAR.model_validate(copy.deepcopy(SCANNED), context={SKIP_INTEGRITY_CHECKS: True})
