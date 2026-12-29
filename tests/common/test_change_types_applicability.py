"""Which assertions an activity evaluates (``evaluates_assertion``, and at each stage ``evaluates_assertion_at``): the
change type, the profile of each stage and target kind, the roots the assertion reads and a built-in's own activity,
and the table the contract ships."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from iltero_schemas.assertions.built_in import BUILT_INS, SHIPPED_ASSERTIONS
from iltero_schemas.assertions.paths import SHIPPED_DOCUMENTS
from iltero_schemas.ast import Assertion, Exists, Literal, Operator, Path, Predicate, Target, parse, roots_read
from iltero_schemas.change_types import (
    ACTIVITIES,
    ActivityName,
    assertions_outside_the_activity,
    evaluates_assertion,
    evaluates_assertion_at,
)
from iltero_schemas.models.common.assertion import Stage, TargetKind
from tests.conftest import VECTORS

BUILD_STARTERS = (
    "ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN",
    "ILT.IMAGE.ARTIFACT.PROVENANCE.SIGNED_FOR_RUN",
    "ILT.IMAGE.ARTIFACT.SOURCE.BUILT_FROM_RUN_COMMIT",
)
# A starter about any change, one about the image release change type's input and one about an infrastructure change's.
ABOUT_ANY_CHANGE = "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED"
ABOUT_AN_IMAGE = "ILT.IMAGE.ARTIFACT.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_BUILD"
ABOUT_A_RESOURCE = "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED"
# An assertion only scanners decide, about a deployed resource.
OBSERVED_BY_SCANNERS = "ILT.IAC.RESOURCE.AWS.RDS.DEPLOYED_STORAGE_ENCRYPTED"
IAC = frozenset({"iac_change"})
IMAGE_DEPLOY = frozenset({"image_deploy"})
IMAGE_PLAN = frozenset({"image_build", "external_image_scan"})
BUILD_ONLY = frozenset({"image_build"})
ANY_CHANGE_AT_PRE_DEPLOY = frozenset({"iac_change", "image_deploy"})
# The vector assertions that exercise one condition each.
RUNTIME_ONLY = "VEC.IAC.RESOURCE.VEC.THING.READS_AT_RUNTIME"
DEPLOYMENT_AT_RUNTIME = "VEC.IAC.DEPLOYMENT.TEST.READS_AT_RUNTIME"
OPTIONAL_PART = "VEC.IAC.CHANGE.TEST.READS_REPLAN_CHECK"
ANY_CHANGE_READING_TESTS = "VEC.COMMON.ARTIFACT.TEST.READS_TESTS"
READS_BUILD_COMMIT = "VEC.IMAGE.ARTIFACT.TEST.READS_BUILD_COMMIT"
# The activities that evaluate each starter this package ships: the table, pinned so that a change to the profiles, the
# parts an assertion reads or the starters shows up here.
EXPECTED: dict[str, frozenset[str]] = {
    "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED": ANY_CHANGE_AT_PRE_DEPLOY,
    "ILT.COMMON.CHANGE.APPROVAL.BOT_COMMITS_REVIEWED": ANY_CHANGE_AT_PRE_DEPLOY,
    "ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED": ANY_CHANGE_AT_PRE_DEPLOY,
    "ILT.COMMON.CHANGE.SOURCE.ALLOWED_PIPELINE": ANY_CHANGE_AT_PRE_DEPLOY,
    "ILT.IAC.CHANGE.APPROVAL.APPROVED_AFTER_PLAN_CHECK": IAC,
    "ILT.IAC.CHANGE.APPROVAL.ACCESS_CHANGE_APPROVED": IAC,
    "ILT.IAC.CHANGE.CONTENT.CHECKED_PLAN_IS_RUN_PLAN": IAC,
    "ILT.IAC.CHANGE.CONTENT.PLAN_FILE_MATCHES": IAC,
    "ILT.IAC.CHANGE.CONTENT.RENDERED_PLAN_MATCHES": IAC,
    "ILT.IAC.CHANGE.CONTENT.REPLAN_MATCHES": IAC,
    "ILT.IAC.CHANGE.TIMING.PLAN_AGE_WITHIN_LIMIT": IAC,
    "ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES": IAC,
    "ILT.IAC.DEPLOYMENT.DRIFT.NO_DRIFT": IAC,
    "ILT.IAC.RESOURCE.AWS.CLOUDTRAIL.ALL_REGIONS": IAC,
    "ILT.IAC.RESOURCE.AWS.CLOUDTRAIL.LOG_VALIDATION": IAC,
    "ILT.IAC.RESOURCE.AWS.CONFIG.RECORDER_ENABLED": IAC,
    "ILT.IAC.RESOURCE.AWS.CONFIG.GLOBAL_RESOURCES_RECORDED": IAC,
    "ILT.IAC.RESOURCE.AWS.EC2.NO_OPEN_SSH_OR_RDP": IAC,
    "ILT.IAC.RESOURCE.AWS.IAM.NO_FULL_ADMIN_POLICY": IAC,
    "ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS": IAC,
    "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC": IAC,
    "ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS": IAC,
    "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED": IAC,
    "ILT.IAC.RESOURCE.AWS.RDS.DEPLOYED_STORAGE_ENCRYPTED": frozenset({"iac_runtime_check"}),
    "ILT.IAC.RESOURCE.AWS.S3.KMS_ENCRYPTED": IAC,
    "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED": IAC,
    "ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN": BUILD_ONLY,
    "ILT.IMAGE.ARTIFACT.PROVENANCE.SIGNED_FOR_RUN": BUILD_ONLY,
    "ILT.IMAGE.ARTIFACT.SOURCE.BUILT_FROM_RUN_COMMIT": BUILD_ONLY,
    "ILT.IMAGE.ARTIFACT.VULNERABILITIES.ALL_PLATFORMS_SCANNED_AT_BUILD": IMAGE_PLAN,
    "ILT.IMAGE.ARTIFACT.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_BUILD": IMAGE_PLAN,
    "ILT.IMAGE.CHANGE.BUILD.BUILT_IN_A_TRACKED_RUN": IMAGE_DEPLOY,
    "ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ALLOWED": IMAGE_DEPLOY,
    "ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_DEPLOY": IMAGE_DEPLOY,
    "ILT.IMAGE.CHANGE.VULNERABILITIES.NO_FIXABLE_CRITICAL_OR_HIGH": IMAGE_DEPLOY,
    "ILT.IMAGE.DEPLOYMENT.CONTENT.DEPLOYED_IMAGE_MATCHES": IMAGE_DEPLOY,
    "ILT.IMAGE.DEPLOYMENT.DRIFT.RUNNING_IMAGE_MATCHES": IMAGE_DEPLOY,
}


def _starter(assertion_id: str) -> Assertion:
    return parse(SHIPPED_DOCUMENTS[assertion_id].read_text(encoding="utf-8"))


def _vector_assertion(assertion_id: str) -> Assertion:
    return parse((VECTORS / "assertions" / f"{assertion_id}.yaml").read_text(encoding="utf-8"))


def _evaluating(assertion: Assertion) -> set[str]:
    return {name for name in ACTIVITIES if evaluates_assertion(name, assertion)}


def _reading(*segments: str) -> Predicate:
    return Predicate(Path(segments), Operator.EQUAL, Literal(1))


def test_an_activity_evaluates_an_assertion_about_its_change_type() -> None:
    about_any = _starter(ABOUT_ANY_CHANGE)
    assert _evaluating(replace(about_any, change_type="image_release")) == {"image_deploy"}
    assert _evaluating(replace(about_any, change_type="iac_change")) == {"iac_change"}


def test_an_activity_evaluates_an_assertion_about_any_change() -> None:
    assert _starter(ABOUT_ANY_CHANGE).change_type is None
    assert _evaluating(_starter(ABOUT_ANY_CHANGE)) == ANY_CHANGE_AT_PRE_DEPLOY


def test_an_activity_with_no_profile_for_the_stage_evaluates_nothing_at_it() -> None:
    assert _evaluating(replace(_starter(ABOUT_ANY_CHANGE), stages=(Stage.RUNTIME,))) == set()
    assert _evaluating(replace(_starter(ABOUT_AN_IMAGE), stages=(Stage.PRE_DEPLOY,))) == set()


def test_an_activity_evaluates_an_assertion_at_a_stage_only_when_the_assertion_names_that_stage() -> None:
    assertion = _starter(ABOUT_A_RESOURCE)
    assert assertion.stages == (Stage.PLAN,)
    assert evaluates_assertion_at("iac_change", assertion, Stage.PLAN)
    assert not any(evaluates_assertion_at("iac_change", assertion, stage) for stage in Stage if stage != Stage.PLAN)


def test_an_assertion_is_evaluated_only_at_the_stage_it_names_not_at_another_the_activity_has() -> None:
    at_runtime = _vector_assertion(RUNTIME_ONLY)
    assert at_runtime.stages == (Stage.RUNTIME,)
    assert evaluates_assertion_at("iac_runtime_check", at_runtime, Stage.RUNTIME)
    assert not evaluates_assertion_at("iac_runtime_check", at_runtime, Stage.PLAN)
    assert not evaluates_assertion_at("iac_change", at_runtime, Stage.RUNTIME)


@pytest.mark.parametrize("kind", [TargetKind.DEPLOYMENT, TargetKind.ASSURANCE])
def test_a_runtime_check_evaluates_no_assertion_about_a_deployment_or_the_assurance_history(kind: TargetKind) -> None:
    assertion = replace(_vector_assertion(DEPLOYMENT_AT_RUNTIME), target=Target(kind, ()))
    assert assertion.stages == (Stage.RUNTIME,)
    assert _evaluating(assertion) == set()
    assert assertions_outside_the_activity("iac_runtime_check", [assertion]) == [assertion]


def test_an_activity_evaluates_an_assertion_when_it_does_so_at_some_stage_of_it() -> None:
    for assertion_id in OBSERVED_BY_SCANNERS, ABOUT_A_RESOURCE:
        assertion = _starter(assertion_id)
        for name in ACTIVITIES:
            assert evaluates_assertion(name, assertion) == any(
                evaluates_assertion_at(name, assertion, stage) for stage in assertion.stages
            )


def test_the_change_type_and_the_rule_for_one_activitys_own_checks_hold_at_every_stage() -> None:
    about_an_image = _starter(ABOUT_AN_IMAGE)
    assert not any(evaluates_assertion_at("iac_change", about_an_image, stage) for stage in Stage)
    for assertion_id in BUILT_INS:
        owner = next(name for name, activity in ACTIVITIES.items() if assertion_id in activity.built_in_ids)
        others = set(ACTIVITIES) - {owner}
        assert not any(
            evaluates_assertion_at(name, _starter(assertion_id), stage) for name in others for stage in Stage
        )


def test_an_activity_with_no_profile_for_the_target_kind_evaluates_nothing_of_it() -> None:
    assertion = _starter(ABOUT_A_RESOURCE)
    assert _evaluating(assertion) == IAC
    assert _evaluating(replace(assertion, target=Target(TargetKind.ARTIFACT, ()))) == set()


def test_an_activity_evaluates_an_assertion_only_when_its_input_carries_every_part_the_assertion_reads() -> None:
    base = _starter(ABOUT_AN_IMAGE)
    assert _evaluating(replace(base, assert_=_reading("artifact", "x"))) == IMAGE_PLAN
    assert _evaluating(replace(base, assert_=_reading("tests", "x"))) == BUILD_ONLY
    assert _evaluating(replace(base, assert_=_reading("artifact", "x"), when=_reading("attestation_outcome", "x"))) == (
        BUILD_ONLY
    )
    assert _evaluating(replace(base, assert_=_reading("artifact", "x"), when=_reading("approvals", "x"))) == set()


def test_an_infrastructure_runtime_check_evaluates_an_assertion_about_a_resource_at_the_runtime_stage() -> None:
    assert _evaluating(_vector_assertion(RUNTIME_ONLY)) == {"iac_runtime_check"}


def test_an_assertion_about_any_change_that_reads_the_test_reports_is_evaluated_by_an_image_build_only() -> None:
    assertion = _vector_assertion(ANY_CHANGE_READING_TESTS)
    assert assertion.change_type is None and roots_read(assertion) == {"tests"}
    assert _evaluating(assertion) == BUILD_ONLY


def test_an_assertion_that_reads_the_parts_of_the_build_commit_check_is_evaluated_by_a_build_and_a_scan() -> None:
    assertion = _vector_assertion(READS_BUILD_COMMIT)
    assert assertion.id not in BUILT_INS
    assert roots_read(assertion) == {"artifact", "verified_source"}
    assert _evaluating(assertion) == IMAGE_PLAN


def test_a_part_an_input_may_carry_counts_as_carried_in_the_vector_assertion_that_reads_it() -> None:
    assertion = _vector_assertion(OPTIONAL_PART)
    assert roots_read(assertion) == {"replan_check"}
    assert _evaluating(assertion) == IAC


def test_item_is_never_a_part_an_input_must_carry() -> None:
    where = Exists(Path(("artifact", "layers")), _reading("item", "x"))
    assert _evaluating(replace(_starter(ABOUT_AN_IMAGE), assert_=where)) == IMAGE_PLAN


def test_a_check_every_record_must_hold_is_evaluated_only_by_the_activity_that_lists_it() -> None:
    for assertion_id in BUILT_INS:
        owners = {name for name, activity in ACTIVITIES.items() if assertion_id in activity.built_in_ids}
        assert len(owners) == 1
        assert _evaluating(_starter(assertion_id)) == owners


def test_a_check_every_record_must_hold_stays_with_its_activity_when_another_carries_its_parts() -> None:
    build_commit = _starter("ILT.IMAGE.ARTIFACT.SOURCE.BUILT_FROM_RUN_COMMIT")
    assert "ILT.IMAGE.ARTIFACT.SOURCE.BUILT_FROM_RUN_COMMIT" in BUILT_INS
    assert _evaluating(build_commit) == BUILD_ONLY
    assert _evaluating(replace(build_commit, id="ORG.IMAGE.ARTIFACT.SOURCE.OWN_COPY")) == IMAGE_PLAN


@pytest.mark.parametrize("assertion_id", BUILD_STARTERS)
def test_the_build_starters_apply_to_a_build_and_not_to_a_scan_of_another_partys_image(assertion_id: str) -> None:
    assertion = _starter(assertion_id)
    assert evaluates_assertion("image_build", assertion)
    assert not evaluates_assertion("external_image_scan", assertion)


def test_the_table_covers_every_starter_this_package_ships() -> None:
    assert set(EXPECTED) == set(SHIPPED_ASSERTIONS)


def test_the_activities_that_evaluate_each_shipped_starter_are_the_table_s() -> None:
    names: set[ActivityName] = set(ACTIVITIES)
    assert {
        assertion_id: {name for name in names if evaluates_assertion(name, _starter(assertion_id))}
        for assertion_id in SHIPPED_ASSERTIONS
    } == {assertion_id: set(activities) for assertion_id, activities in EXPECTED.items()}


def test_the_conformance_vector_holds_every_starter_and_vector_assertion_with_the_answer_the_function_gives() -> None:
    cases = json.loads((VECTORS / "assertion_applicability" / "cases.json").read_text(encoding="utf-8"))["cases"]
    vector_ids = sorted(path.stem for path in (VECTORS / "assertions").glob("VEC.*.yaml"))
    ids = sorted([*SHIPPED_ASSERTIONS, *vector_ids])
    assert [(case["assertion"], case["activity"]) for case in cases] == [(i, name) for i in ids for name in ACTIVITIES]
    for case in cases:
        document = _starter if case["assertion"] in SHIPPED_ASSERTIONS else _vector_assertion
        assertion = document(case["assertion"])
        assert case["applies"] == evaluates_assertion(case["activity"], assertion)
        assert case["applies_at"] == {
            stage.value: evaluates_assertion_at(case["activity"], assertion, stage) for stage in Stage
        }
        assert case["applies"] == any(case["applies_at"].values())
    pinned = {
        **EXPECTED,
        RUNTIME_ONLY: {"iac_runtime_check"},
        OPTIONAL_PART: IAC,
        ANY_CHANGE_READING_TESTS: BUILD_ONLY,
        READS_BUILD_COMMIT: IMAGE_PLAN,
    }
    for case in cases:
        if case["assertion"] in pinned:
            assert case["applies"] == (case["activity"] in pinned[case["assertion"]])


def test_the_assertions_outside_an_activity_are_those_it_does_not_evaluate_sorted_by_id() -> None:
    starters = [_starter(assertion_id) for assertion_id in (ABOUT_AN_IMAGE, *reversed(BUILD_STARTERS))]
    outside = assertions_outside_the_activity("external_image_scan", starters)
    assert [each.id for each in outside] == sorted(BUILD_STARTERS)
    assert all(not evaluates_assertion("external_image_scan", each) for each in outside)
    assert assertions_outside_the_activity("image_build", starters) == []


def test_no_assertion_is_outside_an_activity_when_it_is_given_none() -> None:
    assert assertions_outside_the_activity("iac_change", []) == []


def test_a_runtime_assertion_is_evaluated_by_the_runtime_check_alone() -> None:
    starter = _starter(OBSERVED_BY_SCANNERS)
    assert evaluates_assertion_at("iac_runtime_check", starter, Stage.RUNTIME)
    assert not evaluates_assertion_at("iac_runtime_check", starter, Stage.PLAN)
    assert not evaluates_assertion("iac_change", starter)


def test_a_plan_and_runtime_assertion_is_evaluated_by_the_change_at_plan_and_the_runtime_check_at_runtime() -> None:
    both = replace(_starter(OBSERVED_BY_SCANNERS), stages=(Stage.PLAN, Stage.RUNTIME))
    assert evaluates_assertion_at("iac_runtime_check", both, Stage.RUNTIME)
    assert not evaluates_assertion_at("iac_runtime_check", both, Stage.PLAN)
    assert evaluates_assertion_at("iac_change", both, Stage.PLAN)
    assert not evaluates_assertion_at("iac_change", both, Stage.RUNTIME)


def test_it_is_in_no_post_deployment_required_set_of_the_change() -> None:
    for stage in (Stage.PRE_DEPLOY, Stage.POST_DEPLOY, Stage.POST_VERIFY):
        assert not evaluates_assertion_at("iac_change", _starter(OBSERVED_BY_SCANNERS), stage)
