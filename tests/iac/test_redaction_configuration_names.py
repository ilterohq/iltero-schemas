"""A name the author chose in a plan's configuration is never read as a fixed value, and each place a plan repeats how
it was written is hidden and named by the policy."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.models.common.redaction import is_redaction_marker
from iltero_schemas.models.iac.plan_relations import plan_configures
from iltero_schemas.redaction.common.marks import Mark
from iltero_schemas.redaction.common.paths import TreePath
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY, HIDDEN_PLAN_PLACES
from iltero_schemas.redaction.iac.plan import redact_plan
from iltero_schemas.redaction.iac.terraform import plan_reading
from tests.conftest import VECTORS

PLAN_CASES = json.loads((VECTORS / "redaction" / "iac" / "plan_cases.json").read_text(encoding="utf-8"))["cases"]
EVALUATION_CASES = json.loads((VECTORS / "evaluation" / "cases.json").read_text(encoding="utf-8"))
NAME = "constant_value"
BUCKET = f"module.{NAME}.aws_s3_bucket.logs"
BLOCK = f"module.{NAME}.aws_s3_bucket_public_access_block.logs"
INSIDE: TreePath = ("configuration", "root_module", "module_calls", NAME, "module")


def _named_plan() -> dict[str, Any]:
    """A plan whose module, variable, output, module input and resource argument are each named ``constant_value``."""
    module = {
        "variables": {NAME: {"default": "a-default-value"}},
        "outputs": {NAME: {"expression": {"constant_value": "an-output-value"}}},
        "resources": [
            {
                "address": "aws_s3_bucket.logs",
                "mode": "managed",
                "expressions": {NAME: {"constant_value": "an-argument-value"}},
            },
            {
                "address": "aws_s3_bucket_public_access_block.logs",
                "mode": "managed",
                "expressions": {"bucket": {"references": ["aws_s3_bucket.logs.id"]}},
            },
        ],
    }
    changes = [
        {"address": address, "mode": "managed", "change": {"actions": ["create"], "before": None, "after": {}}}
        for address in (BUCKET, BLOCK)
    ]
    return {
        "format_version": "1.2",
        "resource_changes": changes,
        "configuration": {
            "root_module": {
                "module_calls": {NAME: {"expressions": {NAME: {"constant_value": "an-input-value"}}, "module": module}}
            }
        },
    }


def _kept(plan: dict[str, Any]) -> dict[str, Any]:
    kept: dict[str, Any] = redact_plan("terraform", plan, BUILT_IN_REDACTION_POLICY).tree
    return kept


def _at(tree: Any, path: TreePath) -> Any:
    for key in path:
        tree = tree[key]
    return tree


@pytest.mark.parametrize(
    "path",
    [
        (*INSIDE, "variables", NAME, "default"),
        (*INSIDE, "outputs", NAME, "expression", NAME),
        (*INSIDE, "resources", 0, "expressions", NAME, NAME),
        ("configuration", "root_module", "module_calls", NAME, "expressions", NAME, NAME),
    ],
)
def test_the_value_under_a_name_called_constant_value_is_hidden_and_the_name_stays(path: TreePath) -> None:
    plan = _named_plan()
    marks, _anchors, _names, _settings = plan_reading(plan)
    assert path in {mark.path for mark in marks}
    kept = _kept(plan)
    assert is_redaction_marker(_at(kept, path))
    assert _at(kept, path[:-1]) is not None


def test_a_module_called_constant_value_keeps_its_name_and_its_content_is_read_by_position() -> None:
    kept = _kept(_named_plan())
    inside = kept["configuration"]["root_module"]["module_calls"][NAME]["module"]
    assert "references" in inside["resources"][1]["expressions"]["bucket"]
    assert [change["address"] for change in kept["resource_changes"]] == [BUCKET, BLOCK]


def test_no_mark_is_put_on_a_name_or_on_a_part_of_the_plan_that_is_not_a_fixed_value() -> None:
    marks, _anchors, _names, _settings = plan_reading(_named_plan())
    assert {mark.path for mark in marks} == {
        (*INSIDE, "variables", NAME, "default"),
        (*INSIDE, "outputs", NAME, "expression", NAME),
        (*INSIDE, "resources", 0, "expressions", NAME, NAME),
        ("configuration", "root_module", "module_calls", NAME, "expressions", NAME, NAME),
    }


def test_a_resource_argument_named_like_a_list_of_names_keeps_no_value() -> None:
    plan = _named_plan()
    plan["configuration"]["root_module"]["module_calls"][NAME]["module"]["resources"][0]["expressions"] = {
        "outputs": {"constant_value": "an-argument-value"},
        "variables": {"constant_value": "another-value"},
    }
    marks, _anchors, _names, _settings = plan_reading(plan)
    arguments = (*INSIDE, "resources", 0, "expressions")
    assert {(*arguments, "outputs", NAME), (*arguments, "variables", NAME)} <= {mark.path for mark in marks}


def test_the_resources_a_plan_says_configure_each_other_are_the_same_on_the_plan_as_written_and_as_kept() -> None:
    plan = _named_plan()
    written = plan_configures(plan)
    assert written == {BUCKET: [BLOCK]}
    assert plan_configures(_kept(plan)) == written


def test_an_argument_named_constant_value_still_counts_its_references() -> None:
    plan = _named_plan()
    resources = plan["configuration"]["root_module"]["module_calls"][NAME]["module"]["resources"]
    resources[1]["expressions"] = {NAME: {"references": ["aws_s3_bucket.logs.id"]}}
    assert plan_configures(plan) == {BUCKET: [BLOCK]}
    assert plan_configures(_kept(plan)) == {BUCKET: [BLOCK]}


def _generated() -> dict[str, Any]:
    case = next(case for case in PLAN_CASES if case["name"].endswith("generated_configuration_and_identities"))
    kept: dict[str, Any] = case["kept_plan"]
    return kept


def _reason(tree: Any, path: TreePath) -> str:
    marker = _at(tree, path)
    assert is_redaction_marker(marker), path
    return str(marker["reason"])


@pytest.mark.parametrize(
    "change",
    [
        ("resource_changes", 0, "change"),
        ("resource_drift", 0, "change"),
        ("deferred_changes", 0, "resource_change", "change"),
    ],
)
def test_a_change_listed_anywhere_hides_its_generated_configuration_and_each_identity_it_lists(
    change: TreePath,
) -> None:
    kept = _generated()
    assert _reason(kept, (*change, "generated_config")) == "configuration_value"
    for side in ("before_identity", "after_identity"):
        assert _reason(kept, (*change, side, "bucket")) == "configured_path"
    assert _reason(kept, (*change, "importing", "identity", "bucket")) == "configured_path"
    assert _at(kept, (*change, "importing", "id")) == "acme-logs"


def test_a_deferred_action_invocation_hides_what_it_flags_sensitive_like_an_action_invocation() -> None:
    kept = _generated()
    path = ("deferred_action_invocations", 0, "action_invocation", "config_values", "payload")
    assert _reason(kept, path) == "declared_sensitive"


def test_the_text_of_a_problem_a_state_the_plan_carries_lists_is_hidden() -> None:
    problem = {"message": "the bucket must be named acme-logs"}
    checks = [{"instances": [{"problems": [problem]}]}]
    plan = {"format_version": "1.2", "checks": checks, "prior_state": {"checks": checks}}
    marks, _anchors, _names, _settings = plan_reading(plan)
    assert {mark.path for mark in marks} == {
        ("checks", 0, "instances", 0, "problems", 0, "message"),
        ("prior_state", "checks", 0, "instances", 0, "problems", 0, "message"),
    }


def test_a_fixed_value_shaped_like_a_credential_is_hidden_as_a_fixed_value() -> None:
    case = next(case for case in PLAN_CASES if case["name"].endswith("fixed_value_looks_like_a_credential"))
    reasons = {
        entry["reason"]
        for entry in case["report"]["redacted"]
        if entry["path"][:2] == ["configuration", "root_module"] and entry["path"][-1] == "constant_value"
    }
    assert reasons == {"configuration_value"}


# What each place of a plan the policy names is, found from the marks a sample plan gets.
def _place_of(mark: Mark) -> str:
    path = mark.path
    named = {
        "provider_configuration": "a provider's settings",
        "provisioner_configuration": "a provisioner's settings",
        "unplanned_configuration": "the fixed values in the arguments of a resource the plan does not plan",
    }
    if mark.reason in named:
        return named[mark.reason]
    if mark.reason == "configuration_value":
        if path[0] == "configuration" and path[-1] == "constant_value":
            return "a fixed value in the configuration"
        if path[0] == "configuration" and path[-1] == "default":
            return "a variable's default in the configuration"
        if path[0] == "variables":
            return "a root variable's value"
        if "checks" in path[:2] and path[-1] == "message":
            return "the text of a problem a failed check lists"
        if path[-1] == "generated_config":
            return "the configuration a plan generates"
    raise AssertionError(f"a place the policy does not name: {path} ({mark.reason})")


def _every_place_plan() -> dict[str, Any]:
    plan = _named_plan()
    root = plan["configuration"]["root_module"]
    root["resources"] = [
        {"address": "a.planned", "mode": "managed", "provisioners": [{"type": "local-exec", "expressions": {"x": {}}}]},
        {"address": "a.unplanned", "mode": "managed", "expressions": {"bucket": {"constant_value": "logs"}}},
    ]
    plan["configuration"]["provider_config"] = {
        "aws": {"name": "aws", "expressions": {"region": {"references": ["x"]}}}
    }
    plan["resource_changes"].append(
        {
            "address": "a.planned",
            "mode": "managed",
            "change": {"actions": ["create"], "before": None, "after": {}, "generated_config": "resource {}"},
        }
    )
    plan["variables"] = {"region": {"value": "eu-west-1"}}
    plan["checks"] = [{"instances": [{"problems": [{"message": "text"}]}]}]
    return plan


def test_each_place_the_policy_names_is_a_place_the_plan_hides_and_each_place_it_hides_is_named() -> None:
    marks, _anchors, _names, _settings = plan_reading(_every_place_plan())
    found = {_place_of(mark) for mark in marks if mark.reason != "declared_sensitive"}
    assert found == set(HIDDEN_PLAN_PLACES)


def test_both_evaluation_samples_of_two_plans_that_differ_in_a_hidden_value_name_the_digest_of_the_region_plans() -> (
    None
):
    digests = {case["redacted_plan_digest"] for case in PLAN_CASES if "feeds_a_provider_region" in case["name"]}
    assert len(digests) == 1
    cases = [
        case for case in EVALUATION_CASES if "differing_from_the_checked_plan_only_in_a_hidden_value" in case["name"]
    ]
    assert len(cases) == 2
    for case in cases:
        assert {case["input"]["plan"]["digest"], case["input"]["deployment"]["plan"]["digest"]} == digests
