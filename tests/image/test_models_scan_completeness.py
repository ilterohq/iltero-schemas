"""When a scan run counts as having read every platform image, against the vectors in ``external_scans/``."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.models.image.cited_scans import PlatformImageScans
from iltero_schemas.models.image.scan_completeness import read_every_platform_image_decided
from tests.conftest import VECTORS

CASES: list[dict[str, Any]] = json.loads((VECTORS / "external_scans" / "cases.json").read_text(encoding="utf-8"))[
    "completeness_cases"
]


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_a_scan_run_read_every_platform_image_decided_as_the_vector_says(case: dict[str, Any]) -> None:
    platform_images = [PlatformImageScans.model_validate(each) for each in case["platform_images"]]
    assert read_every_platform_image_decided(platform_images) is case["read_every_platform_image_decided"]
