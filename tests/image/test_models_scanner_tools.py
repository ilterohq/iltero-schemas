"""A container image build or deploy names only the scanners of its change type: Grype and Trivy."""

from __future__ import annotations

import pytest

from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import IMAGE_BUILD_ACTIVITY, IMAGE_DEPLOY_ACTIVITY, ActivityName
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS


@pytest.mark.parametrize(
    ("name", "stage"), [(IMAGE_BUILD_ACTIVITY, Stage.PLAN), (IMAGE_DEPLOY_ACTIVITY, Stage.PRE_DEPLOY)]
)
def test_an_image_activity_names_the_image_scanners_and_keeps_their_reports_at_one_stage(
    name: ActivityName, stage: Stage
) -> None:
    activity = ACTIVITIES[name]
    assert activity.scanner_tools == frozenset(IMAGE_SCANNER_TOOLS)
    assert activity.stages_that_keep_scanner_reports == frozenset({stage})
    assert activity.stages_whose_checks_scanner_results_decide == frozenset()
