"""The change types: the registry of every change type and activity, and what each activity's declaration names."""

from __future__ import annotations

import json
from typing import get_args

import pytest

from iltero_schemas.change_types import ACTIVITIES, CHANGE_TYPES, ActivityName, ChangeTypeName
from iltero_schemas.change_types.common.scanner_requirements import check_scanner_requirements
from iltero_schemas.change_types.iac.change import IacChange
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.change_type import CHANGE_TYPE_OF, CHECKED_CONTENT_KIND_OF
from iltero_schemas.models.common.scanners import MAX_SCANNER_REQUIREMENTS, SCANNER_TOOLS, ScannerRequirement
from iltero_schemas.scanners.iac.runs import IAC_SCANNER_RUNS
from iltero_schemas.scanners.image.runs import IMAGE_SCANNER_RUNS
from tests.conftest import VECTORS


def test_every_change_type_and_activity_the_contract_names_is_registered() -> None:
    assert set(CHANGE_TYPES) == set(get_args(ChangeTypeName))
    assert set(ACTIVITIES) == set(get_args(ActivityName))
    assert all(activity.change_type in CHANGE_TYPES for activity in ACTIVITIES.values())


def test_the_change_type_and_checked_content_of_each_activity_agree_with_its_declaration() -> None:
    assert dict(CHANGE_TYPE_OF) == {name: activity.change_type for name, activity in ACTIVITIES.items()}
    assert set(CHECKED_CONTENT_KIND_OF) == set(ACTIVITIES)


def test_only_an_infrastructure_changes_pre_deploy_inputs_carry_a_part_of_the_record() -> None:
    record = CAR.model_validate(
        json.loads((VECTORS / "records" / "iac" / "tracked_run_deployed.json").read_text(encoding="utf-8"))
    )
    assert isinstance(record.change, IacChange)
    for name, activity in ACTIVITIES.items():
        for stage in Stage:
            parts = activity.input_parts_of_the_record(record, stage)
            if name == "iac_change" and stage is Stage.PRE_DEPLOY:
                assert parts == {"replan_check": record.change.replan_check}
            else:
                assert parts == {}


def test_every_activity_names_scanners_of_the_one_list_and_decides_by_them_only_at_a_stage_that_keeps_reports() -> None:
    for activity in ACTIVITIES.values():
        assert activity.scanner_tools <= set(SCANNER_TOOLS)
        assert activity.scanner_tools or not activity.stages_that_keep_scanner_reports
        assert activity.stages_that_keep_scanner_reports <= set(activity.stages)
        assert activity.stages_whose_checks_scanner_results_decide <= activity.stages_that_keep_scanner_reports


def test_every_scanner_an_activity_may_name_has_the_reviewed_runs_of_its_change_type() -> None:
    for activity in ACTIVITIES.values():
        # The pipeline alone runs the scanner of the deployed resources, so no reviewed run names it.
        assert set(activity.scanner_runs) == activity.scanner_tools - {"prowler"}
    assert ACTIVITIES["iac_change"].scanner_runs is IAC_SCANNER_RUNS
    assert ACTIVITIES["image_build"].scanner_runs is ACTIVITIES["image_deploy"].scanner_runs is IMAGE_SCANNER_RUNS


def test_every_scanner_is_one_some_activity_may_name() -> None:
    assert set().union(*(activity.scanner_tools for activity in ACTIVITIES.values())) == set(SCANNER_TOOLS)


def test_a_group_of_scanners_names_only_scanners_its_activity_may_name() -> None:
    activity = ACTIVITIES["image_build"]
    check_scanner_requirements(activity, [ScannerRequirement(any_of=["grype", "trivy"])], "a build")
    with pytest.raises(ValueError, match="the scanner requirements of a build may name only scanners of its activity"):
        check_scanner_requirements(activity, [ScannerRequirement(any_of=["checkov"])], "a build")


@pytest.mark.parametrize("activity", sorted(ACTIVITIES))
def test_every_distinct_group_of_an_activitys_scanners_fits_in_the_most_groups_a_record_names(
    activity: ActivityName,
) -> None:
    """A scanner may be in several groups and each group is named once, so n scanners allow 2**n - 1 groups."""
    assert 2 ** len(ACTIVITIES[activity].scanner_tools) - 1 <= MAX_SCANNER_REQUIREMENTS


# The record body of each activity, by the activity it names.
BODIES = {
    get_args(body.model_fields["activity"].annotation)[0]: body
    for body in get_args(CAR.model_fields["change"].annotation)
}


def test_only_an_activity_that_changes_nothing_names_no_check_that_binds_its_evaluations_to_what_was_carried_out() -> (
    None
):
    """Only a run type that changes nothing, whose body has no change digest, may name no such check; any other activity
    names one, so a reader never takes a missing check for a passed one."""
    assert set(BODIES) == set(ACTIVITIES)
    for name, activity in ACTIVITIES.items():
        if activity.carried_out_matches_checked is None:
            assert activity.run_type in ("scan", "runtime_check") and "digest" not in BODIES[name].model_fields, name
            assert activity.always_evaluated == {}, name
        else:
            assertion_id, stage = activity.carried_out_matches_checked
            assert assertion_id in activity.always_evaluated[stage], name
    assert [name for name, activity in ACTIVITIES.items() if activity.carried_out_matches_checked is None] == [
        "iac_runtime_check",
        "external_image_scan",
    ]
