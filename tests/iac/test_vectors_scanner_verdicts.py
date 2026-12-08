"""A scanner's results decide a subject the same way everywhere: each case names a scanner checks entry, the
observations of a report (real, or written by hand where its name says so), a subject, the paths the plan leaves
unknown on each resource and the resources that configure the subject, and the verdict every program gives it. A
runtime case names the observations of a Prowler report and the cloud identity of one resource instead."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.canonical import redacted_plan_digest_of_kept
from iltero_schemas.models.iac.identity_resolution import identity_key
from iltero_schemas.models.iac.scanner_check_mapping import ScannerChecks
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.scanner_verdicts import deployed_resource_verdicts, plan_unknown_paths, scanner_verdicts
from iltero_schemas.models.providers.aws import AwsReadIdentity
from tests.conftest import VECTORS

CASES: list[dict[str, Any]] = json.loads(
    (VECTORS / "scanner_verdicts" / "iac" / "cases.json").read_text(encoding="utf-8")
)
RUNTIME_CASES: list[dict[str, Any]] = json.loads(
    (VECTORS / "scanner_verdicts" / "iac" / "runtime_cases.json").read_text(encoding="utf-8")
)
PROWLER = VECTORS / "scanner_reports" / "iac" / "prowler"
# What a runtime case names for the observations of the report as Prowler wrote it, with no edit.
CAPTURED = "captured"


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_a_scanner_verdict_vector_is_reproduced(case: dict[str, Any]) -> None:
    observations = ScannerObservations.model_validate(
        json.loads((VECTORS / "scanner_observations" / "iac" / case["observations"]).read_text(encoding="utf-8"))
    )
    checks = ScannerChecks.model_validate(case["scanner_checks"])
    verdict = scanner_verdicts(checks, observations, [case["subject"]], case["configures"], case["unknown_paths"])[
        case["subject"]
    ]
    assert (verdict.status, verdict.status_reason) == (case["status"], case["status_reason"])


def _prowler_observations(name: str) -> ScannerObservations:
    if name == CAPTURED:
        return ScannerObservations.model_validate(json.loads((PROWLER / "observations.json").read_bytes()))
    cases = json.loads((PROWLER / "cases.json").read_text(encoding="utf-8"))
    return ScannerObservations.model_validate(next(case for case in cases if case["name"] == name)["observations"])


@pytest.mark.parametrize("case", RUNTIME_CASES, ids=[case["name"] for case in RUNTIME_CASES])
def test_a_runtime_scanner_verdict_vector_is_reproduced(case: dict[str, Any]) -> None:
    identity = AwsReadIdentity(provider="aws", scheme="aws_arn", value=case["subject"])
    verdict = deployed_resource_verdicts(
        ScannerChecks.model_validate(case["scanner_checks"]), _prowler_observations(case["observations"]), [identity]
    )[identity_key(identity)]
    assert (verdict.status, verdict.status_reason) == (case["status"], case["status_reason"])


def test_the_captured_plan_case_names_every_path_the_plan_leaves_unknown_on_its_resource() -> None:
    plan = json.loads((VECTORS / "scanner_reports" / "iac" / "rds_public_unknown_plan.json").read_text("utf-8"))
    resource = next(rc for rc in plan["resource_changes"] if rc["address"] == "aws_db_instance.example")
    unknown = plan_unknown_paths(resource["change"]["after_unknown"])
    assert "publicly_accessible" in unknown
    captured = [case for case in CASES if case["name"].startswith("captured_")]
    assert len(captured) == 2
    assert all(case["unknown_paths"] == {"aws_db_instance.example": unknown} for case in captured)


def test_the_captured_cases_name_the_digest_of_the_plan_they_ship() -> None:
    reports = VECTORS / "scanner_reports" / "iac"
    plan = json.loads((reports / "rds_public_unknown_plan.json").read_text(encoding="utf-8"))
    cases = json.loads((reports / "cases.json").read_text(encoding="utf-8"))
    mine = [case for case in cases if case["name"].startswith("rds_public_unknown_")]
    assert len(mine) == 2
    assert {case["kept_plan_digest"] for case in mine} == {redacted_plan_digest_of_kept("terraform", plan)}
