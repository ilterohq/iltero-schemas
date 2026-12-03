"""The scan run a deploy cites among the accepted scan runs of an image (``scan_run_to_cite``) and when a scan run
counts as having read every platform image (``read_every_platform_image_decided``), against the vectors in
``scan_run_choice/``."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.models.image.cited_scans import PlatformImageScans
from iltero_schemas.models.image.scan_run_choice import (
    ScanRunCandidate,
    read_every_platform_image_decided,
    scan_run_to_cite,
)
from tests.conftest import VECTORS

CASES: dict[str, Any] = json.loads((VECTORS / "scan_run_choice" / "cases.json").read_text(encoding="utf-8"))


def _candidates(case: dict[str, Any]) -> list[ScanRunCandidate]:
    return [ScanRunCandidate(**each) for each in case["candidates"]]


@pytest.mark.parametrize("case", CASES["cases"], ids=lambda case: case["name"])
def test_the_scan_run_a_deploy_cites_is_the_one_the_vector_names(case: dict[str, Any]) -> None:
    found = scan_run_to_cite(_candidates(case))
    assert (found.run_id if found is not None else None) == case["cited"]


@pytest.mark.parametrize("case", CASES["cases"], ids=lambda case: case["name"])
def test_the_order_the_scan_runs_arrived_in_never_decides_which_is_cited(case: dict[str, Any]) -> None:
    candidates = _candidates(case)
    assert scan_run_to_cite(candidates[::-1]) == scan_run_to_cite(candidates)


def test_a_newer_scan_that_kept_no_report_never_hides_an_older_scan_that_read_every_platform_image() -> None:
    older = ScanRunCandidate("11111111-1111-4111-8111-1111111111ab", "2026-11-20T09:00:00Z", True)
    newer = ScanRunCandidate("22222222-2222-4222-8222-2222222222ab", "2026-11-26T09:00:00Z", False)
    assert scan_run_to_cite([older, newer]) == older
    assert scan_run_to_cite([newer]) == newer


def test_a_newer_scan_with_reports_that_cannot_decide_never_replaces_an_older_scan_that_read_every_platform_image() -> (
    None
):
    by_name = {case["name"]: case for case in CASES["cases"]}
    case = by_name[
        "an_older_scan_that_read_every_platform_image_decided_is_cited_beside_a_newer_one_with_undecided_results"
    ]
    assert [each["read_every_platform_image_decided"] for each in case["candidates"]] == [True, False]
    assert scan_run_to_cite(_candidates(case)) == _candidates(case)[0]


@pytest.mark.parametrize("case", CASES["completeness_cases"], ids=lambda case: case["name"])
def test_a_scan_run_read_every_platform_image_decided_as_the_vector_says(case: dict[str, Any]) -> None:
    platform_images = [PlatformImageScans.model_validate(each) for each in case["platform_images"]]
    assert read_every_platform_image_decided(platform_images) is case["read_every_platform_image_decided"]
