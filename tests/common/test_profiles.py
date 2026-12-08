"""Profiles: one per activity and valid combination, the path roots derived from them, `resource` only for a resource
target."""

from __future__ import annotations

import pytest

from iltero_schemas.ast import allowed_roots
from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.models.common.assertion import COMBINATIONS, Stage, TargetKind
from iltero_schemas.models.common.change_type import CHANGE_TYPE_OF, ActivityName
from iltero_schemas.profiles import (
    ALWAYS_REQUIRED_PARTS,
    PROFILES,
    profile_for,
    reads_checked_content,
    reads_part,
    reads_server_held_parts,
    roots_for,
)

# The documented table: which parts each stage of an infrastructure change provides, beyond the three every stage has.
DOCUMENTED = {
    Stage.PLAN: {"source", "change", "plan", "subject"},
    Stage.PRE_DEPLOY: {
        "source",
        "change",
        "plan",
        "subject",
        "evaluations",
        "approvals",
        "commit_review",
        "run",
        "verified_source",
        "apply_job_details",
        "apply_job_timing",
        "replan_check",
    },
    Stage.POST_DEPLOY: {"source", "change", "plan", "subject", "deployment"},
    Stage.POST_VERIFY: {"source", "subject", "deployment", "drift_check", "assurance"},
    Stage.RUNTIME: {"source", "subject", "deployment", "assurance"},
}
# The parts a build's input provides at its plan stage, beyond the three every stage has.
BUILD = {"source", "subject", "artifact", "tests", "vulnerability_findings", "verified_source", "attestation_outcome"}


def test_every_activity_has_one_profile_for_each_combination_at_its_stages() -> None:
    expected = {
        (activity, stage, kind)
        for activity, change_type in CHANGE_TYPE_OF.items()
        for _type, stage, kind in COMBINATIONS[change_type]
        if stage in ACTIVITIES[activity].stages
    }
    # No assertion declares it: a resource check the plan stage postponed is settled with it.
    assert set(PROFILES) == expected | {("iac_change", Stage.POST_VERIFY, TargetKind.RESOURCE)}


@pytest.mark.parametrize("key", sorted(PROFILES), ids=lambda key: "-".join(str(part) for part in key))
def test_every_profile_always_carries_the_envelope_and_a_subject(key: tuple[ActivityName, Stage, TargetKind]) -> None:
    profile = PROFILES[key]
    assert ALWAYS_REQUIRED_PARTS | {"subject"} <= profile.required
    assert not profile.required & profile.optional


def test_the_plan_resource_profile_is_exactly_what_a_plan_can_know() -> None:
    profile = profile_for("iac_change", Stage.PLAN, TargetKind.RESOURCE)
    assert profile.name == "plan_resource"
    assert profile.required == ALWAYS_REQUIRED_PARTS | {"source", "change", "plan", "subject", "resource"}
    assert profile.optional == frozenset()


def test_the_plan_artifact_profile_is_exactly_what_a_build_can_know() -> None:
    profile = profile_for("image_build", Stage.PLAN, TargetKind.ARTIFACT)
    assert profile.name == "plan_artifact"
    assert profile.required == ALWAYS_REQUIRED_PARTS | BUILD
    assert profile.optional == frozenset()


def test_resource_is_required_only_for_a_resource_target() -> None:
    assert "resource" in profile_for("iac_runtime_check", Stage.RUNTIME, TargetKind.RESOURCE).required
    assert "resource" not in profile_for("iac_runtime_check", Stage.RUNTIME, TargetKind.DEPLOYMENT).roots
    assert "resource" not in profile_for("iac_change", Stage.PRE_DEPLOY, TargetKind.CHANGE).roots


def test_the_path_roots_are_the_documented_table() -> None:
    for (activity, stage, kind), profile in PROFILES.items():
        if CHANGE_TYPE_OF[activity] != "iac_change" or (stage, kind) == (Stage.POST_VERIFY, TargetKind.RESOURCE):
            continue
        expected = ALWAYS_REQUIRED_PARTS | DOCUMENTED[stage] | ({"resource"} if kind is TargetKind.RESOURCE else set())
        assert allowed_roots("iac_change", stage, kind) == profile.roots == expected


def test_the_pre_deploy_input_of_each_deploying_activity_carries_the_verified_source() -> None:
    for activity in ("iac_change", "image_deploy"):
        assert "verified_source" in profile_for(activity, Stage.PRE_DEPLOY, TargetKind.CHANGE).required
    assert "verified_source" in roots_for(None, Stage.PRE_DEPLOY, TargetKind.CHANGE)


def test_an_assertion_about_any_change_reads_what_every_activity_there_shares() -> None:
    infrastructure = profile_for("iac_change", Stage.PRE_DEPLOY, TargetKind.CHANGE).roots
    image = profile_for("image_deploy", Stage.PRE_DEPLOY, TargetKind.CHANGE).roots
    assert roots_for(None, Stage.PRE_DEPLOY, TargetKind.CHANGE) == infrastructure & image
    assert {"change", "approvals", "run"} <= infrastructure & image and "plan" not in image
    assert roots_for(None, Stage.PLAN, TargetKind.ARTIFACT) == ALWAYS_REQUIRED_PARTS | BUILD


def test_an_assertion_about_a_change_type_reads_only_its_own_activities_profiles() -> None:
    with pytest.raises(ValueError, match="stage 'plan' is not valid for target kind 'artifact'"):
        roots_for("iac_change", Stage.PLAN, TargetKind.ARTIFACT)


def test_only_a_build_reads_server_held_parts_at_the_plan_stage() -> None:
    assert reads_server_held_parts("image_build", Stage.PLAN)
    assert not reads_server_held_parts("iac_change", Stage.PLAN)
    assert reads_server_held_parts("iac_change", Stage.PRE_DEPLOY)


def test_a_build_reads_no_approvals() -> None:
    assert not reads_part("image_build", Stage.PLAN, "approvals")
    assert reads_part("iac_change", Stage.PRE_DEPLOY, "approvals")


@pytest.mark.parametrize(
    ("stage", "reads"),
    [
        (Stage.PLAN, {"plan", "container_image"}),
        (Stage.PRE_DEPLOY, {"plan", "container_image"}),
        (Stage.POST_DEPLOY, {"plan", "container_image"}),
        (Stage.POST_VERIFY, {None, "plan", "container_image"}),
        (Stage.RUNTIME, {None}),
    ],
)
def test_the_stages_that_read_the_checked_content(stage: Stage, reads: set[str | None]) -> None:
    assert reads_checked_content(stage) == reads


def test_always_is_what_every_profile_requires() -> None:
    assert ALWAYS_REQUIRED_PARTS == {"evaluation", "organization_scope", "reference_time"}


def test_an_invalid_combination_has_no_profile() -> None:
    with pytest.raises(ValueError, match="stage 'plan' is not valid for target kind 'change'"):
        profile_for("iac_change", Stage.PLAN, TargetKind.CHANGE)


def test_the_post_verify_stage_has_no_profile_for_the_assurance_history() -> None:
    with pytest.raises(ValueError, match="stage 'post_verify' is not valid for target kind 'assurance'"):
        profile_for("iac_change", Stage.POST_VERIFY, TargetKind.ASSURANCE)


def test_a_postponed_check_is_settled_over_the_values_after_the_apply_and_the_plan_it_came_from() -> None:
    profile = profile_for("iac_change", Stage.POST_VERIFY, TargetKind.RESOURCE)
    assert profile.roots == ALWAYS_REQUIRED_PARTS | {"subject", "resource", "plan", "deployment", "source"}
    assert "change" not in profile.roots
