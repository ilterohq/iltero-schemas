"""The fixed values a Terraform plan repeats from how it was written are hidden, whatever a policy says."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from iltero_schemas.models.common.redaction import RedactionPolicyDocument, is_redaction_marker
from iltero_schemas.redaction.common.paths import TreePath
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY, policy_from_document
from iltero_schemas.redaction.common.problems import redaction_problems
from iltero_schemas.redaction.iac.plan import redact_plan, redacted_plan_digest
from iltero_schemas.redaction.iac.terraform import check_message_paths, plan_reading
from tests.conftest import VECTORS

PLAN_CASES = json.loads((VECTORS / "redaction" / "iac" / "plan_cases.json").read_text(encoding="utf-8"))["cases"]
PROBLEM_CASES = json.loads((VECTORS / "redaction_problems" / "cases.json").read_text(encoding="utf-8"))["cases"]
CAPTURED = next(case for case in PLAN_CASES if case["name"].startswith("terraform_plan_repeating_each_fixed_value"))
REGION_PLANS = [case for case in PLAN_CASES if "feeds_a_provider_region" in case["name"]]
GENERATED = next(case for case in PLAN_CASES if case["name"].endswith("generated_configuration_and_identities"))
LONG_VALUE = "value-of-eight-or-more-characters"


def _at(tree: Any, path: TreePath) -> Any:
    for key in path:
        tree = tree[key]
    return tree


def _kept(plan: dict[str, Any], **extra: Any) -> dict[str, Any]:
    kept: dict[str, Any] = redact_plan("terraform", {**plan, **extra}, BUILT_IN_REDACTION_POLICY).tree
    return kept


def _reason(tree: Any, path: TreePath) -> str:
    marker = _at(tree, path)
    assert is_redaction_marker(marker), path
    return str(marker["reason"])


def _plan(configuration: dict[str, Any], **extra: Any) -> dict[str, Any]:
    """A plan with the one resource ``a.b`` planned (so its configuration is not an unplanned resource's)."""
    change: dict[str, Any] = {"actions": ["create"], "before": None, "after": {}, "after_sensitive": {}}
    planned = [{"address": "a.b", "change": change}]
    return {"format_version": "1.2", "configuration": configuration, "resource_changes": planned, **extra}


@pytest.mark.parametrize(
    "path",
    [
        ("configuration", "root_module", "resources", 5, "expressions", "input", "constant_value"),
        ("configuration", "root_module", "resources", 2, "count_expression", "constant_value"),
        ("configuration", "root_module", "resources", 3, "for_each_expression", "constant_value"),
        ("configuration", "root_module", "outputs", "o", "expression", "constant_value"),
        ("configuration", "root_module", "module_calls", "m", "expressions", "who", "constant_value"),
        (
            *("configuration", "root_module", "module_calls", "m", "module", "outputs", "w"),
            *("expression", "constant_value"),
        ),
        (
            *("configuration", "root_module", "module_calls", "m", "module", "variables"),
            *("who", "default"),
        ),
        ("configuration", "root_module", "variables", "owner", "default"),
        ("variables", "note", "value"),
        ("variables", "owner", "value"),
        ("checks", 0, "instances", 0, "problems", 0, "message"),
    ],
    ids=lambda path: ".".join(map(str, path[-3:])),
)
def test_a_fixed_value_is_hidden_in_each_place_the_plan_repeats_how_it_was_written(path: TreePath) -> None:
    assert _reason(CAPTURED["kept_plan"], path) == "configuration_value"
    assert _at(CAPTURED["plan"], path) is not None


def test_the_names_the_types_and_the_references_of_the_configuration_stay_readable() -> None:
    plan, kept = CAPTURED["plan"], CAPTURED["kept_plan"]
    assert kept["configuration"]["root_module"]["resources"][1]["expressions"]["input"]["references"] == [
        "var.owner",
        "var.note",
    ]
    names = [resource["address"] for resource in kept["configuration"]["root_module"]["resources"]]
    assert names == [resource["address"] for resource in plan["configuration"]["root_module"]["resources"]]
    variables = kept["configuration"]["root_module"]["variables"]
    assert variables.keys() == plan["configuration"]["root_module"]["variables"].keys()


def test_a_map_written_as_one_fixed_value_is_hidden_with_its_keys() -> None:
    kept = CAPTURED["kept_plan"]
    literal = kept["configuration"]["root_module"]["resources"][5]["expressions"]["input"]["constant_value"]
    assert set(literal) == {"__redacted", "reason", "present", "type"} and literal["type"] == "object"
    assert "owner-literal" not in json.dumps(kept["configuration"]) and "tags" not in json.dumps(kept["configuration"])


def test_a_configured_path_still_hides_the_value_in_the_planned_values() -> None:
    changes = CAPTURED["kept_plan"]["resource_changes"]
    literal = next(change for change in changes if change["address"] == "terraform_data.literal")
    assert _reason(literal, ("change", "after", "input", "tags", "owner")) == "configured_path"


def test_an_exempt_path_does_not_bring_back_a_fixed_value_of_the_configuration() -> None:
    document = RedactionPolicyDocument.model_validate(
        {
            "id": "iltero.redaction",
            "version": "1",
            "additional_paths": [],
            "exempt_paths": [{"path": "input", "reason": "reviewed"}, {"path": "tags.owner", "reason": "reviewed"}],
        }
    )
    kept = redact_plan("terraform", CAPTURED["plan"], policy_from_document(document)).tree
    path = ("configuration", "root_module", "resources", 5, "expressions", "input", "constant_value")
    assert _reason(kept, path) == "configuration_value"
    assert _reason(kept, ("variables", "note", "value")) == "configuration_value"


def test_a_value_the_tool_declared_sensitive_keeps_its_own_reason_and_is_marked_once() -> None:
    plan = _plan(
        {
            "root_module": {
                "variables": {"launch_code": {"sensitive": True, "default": LONG_VALUE}},
                "module_calls": {
                    "m": {
                        "expressions": {"answer": {"constant_value": LONG_VALUE}},
                        "module": {"variables": {"answer": {"sensitive": True}}},
                    }
                },
            }
        },
        variables={"launch_code": {"value": LONG_VALUE}},
    )
    marks, _anchors, _names, _settings = plan_reading(plan)
    places = [
        ("configuration", "root_module", "variables", "launch_code", "default"),
        ("variables", "launch_code", "value"),
        ("configuration", "root_module", "module_calls", "m", "expressions", "answer"),
    ]
    for place in places:
        assert [mark.reason for mark in marks if mark.path == place] == ["declared_sensitive"]
    assert not any(
        mark.path[: len(place)] == place and len(mark.path) > len(place) for mark in marks for place in places
    )
    kept = _kept(plan)
    assert _reason(kept, places[0]) == "declared_sensitive"
    assert _reason(kept, places[1]) == "declared_sensitive"


def test_a_setting_hidden_whatever_it_looks_like_keeps_its_reason() -> None:
    plan = _plan(
        {
            "provider_config": {"aws": {"expressions": {"region": {"constant_value": "eu-west-1"}}}},
            "root_module": {
                "resources": [
                    {
                        "address": "null_resource.a",
                        "expressions": {"triggers": {"constant_value": "x"}},
                        "provisioners": [{"type": "local-exec", "expressions": {"command": {"constant_value": "ls"}}}],
                        "count_expression": {"constant_value": 0},
                    }
                ]
            },
        },
        resource_changes=[],
    )
    kept = _kept(plan)
    root = ("configuration", "root_module", "resources", 0)
    assert (
        _reason(kept, ("configuration", "provider_config", "aws", "expressions", "region")) == "provider_configuration"
    )
    assert _reason(kept, (*root, "provisioners", 0, "expressions")) == "provisioner_configuration"
    assert _reason(kept, (*root, "expressions", "triggers", "constant_value")) == "unplanned_configuration"
    assert _reason(kept, (*root, "count_expression", "constant_value")) == "configuration_value"


def test_a_fixed_value_is_not_declared_sensitive_so_the_same_text_elsewhere_stays_readable() -> None:
    plan = _plan(
        {"root_module": {"resources": [{"address": "a.b", "expressions": {"name": {"constant_value": LONG_VALUE}}}]}},
        resource_changes=[
            {
                "address": "a.b",
                "change": {"actions": ["create"], "before": None, "after": {"name": LONG_VALUE}, "after_sensitive": {}},
            }
        ],
    )
    kept = _kept(plan)
    assert kept["resource_changes"][0]["change"]["after"]["name"] == LONG_VALUE
    assert _reason(kept, ("configuration", "root_module", "resources", 0, "expressions", "name", "constant_value")) == (
        "configuration_value"
    )


def test_a_fixed_value_gives_one_mark_whatever_it_holds() -> None:
    held = {"constant_value": {"constant_value": 1}, "list": [{"constant_value": 2}]}
    plan = _plan({"root_module": {"resources": [{"address": "a.b", "expressions": {"x": {"constant_value": held}}}]}})
    marks, _anchors, _names, _settings = plan_reading(plan)
    place = ("configuration", "root_module", "resources", 0, "expressions", "x", "constant_value")
    assert [mark.path for mark in marks] == [place]


def test_generated_configuration_is_hidden_whole_and_a_policy_path_applies_under_each_identity() -> None:
    kept = GENERATED["kept_plan"]
    change = ("resource_changes", 0, "change")
    assert _reason(kept, (*change, "generated_config")) == "configuration_value"
    for side in ("before_identity", "after_identity"):
        assert _reason(kept, (*change, side, "bucket")) == "configured_path"
    assert _reason(kept, ("planned_values", "root_module", "resources", 0, "identity", "bucket")) == "configured_path"
    assert kept["resource_changes"][0]["change"]["importing"]["id"] == "acme-logs"


def test_two_plans_that_differ_only_in_a_root_variable_that_feeds_a_provider_region_have_one_digest() -> None:
    first, second = REGION_PLANS
    assert first["plan"]["variables"] != second["plan"]["variables"]
    assert {key: value for key, value in first["plan"].items() if key != "variables"} == {
        key: value for key, value in second["plan"].items() if key != "variables"
    }
    assert first["redacted_plan_digest"] == second["redacted_plan_digest"]
    assert "eu-west-1" not in json.dumps(first["kept_plan"]) and "us-east-1" not in json.dumps(second["kept_plan"])


def test_a_change_the_plan_makes_to_a_resource_still_changes_the_digest() -> None:
    plan = copy.deepcopy(REGION_PLANS[0]["plan"])
    plan["resource_changes"][0]["change"]["after"]["bucket"] = "acme-other-logs"
    assert redacted_plan_digest("terraform", plan, BUILT_IN_REDACTION_POLICY) != REGION_PLANS[0]["redacted_plan_digest"]


def test_a_value_left_in_each_place_a_plan_repeats_how_it_was_written_is_found_and_hidden() -> None:
    case = next(c for c in PROBLEM_CASES if c["name"].startswith("plan_with_fixed_values_left_in_each_place"))
    assert {problem["rule"] for problem in case["problems"]} == {"configuration_value"}
    assert {problem["path"][0] for problem in case["problems"]} == {
        "configuration",
        "variables",
        "checks",
        "resource_changes",
    }
    assert case["count"] == len(case["problems"])
    kept = _kept(case["document"])
    marks, anchors, _names, _settings = plan_reading(kept)
    assert redaction_problems(BUILT_IN_REDACTION_POLICY, kept, marks=marks, anchors=anchors, names=()).count == 0


def test_a_hidden_fixed_value_under_a_key_that_names_a_credential_leaves_nothing_to_hide_again() -> None:
    plan = _plan(
        {
            "root_module": {
                "resources": [
                    {"address": "a.b", "expressions": {"manage_master_user_password": {"constant_value": True}}}
                ]
            }
        }
    )
    kept = _kept(plan)
    place = ("configuration", "root_module", "resources", 0, "expressions", "manage_master_user_password")
    assert _reason(kept, (*place, "constant_value")) == "configuration_value"
    marks, anchors, _names, _settings = plan_reading(kept)
    assert redaction_problems(BUILT_IN_REDACTION_POLICY, kept, marks=marks, anchors=anchors, names=()).count == 0


def test_the_text_of_each_problem_in_a_plans_check_results_is_hidden() -> None:
    """``check_message_paths`` names the places a plan hides the text of each problem in its check results. The Iltero
    CLI uses it to hide the same places in its copy of a plan's checks."""
    checks = [
        {"instances": [{"problems": [{"message": "first"}, {"other": 1}, {"message": "second"}]}, {"problems": []}]},
        {"instances": [{"problems": [{"message": "third"}]}]},
        "not a check",
        {"instances": "not a list"},
        {},
    ]
    expected = [
        ("checks", 0, "instances", 0, "problems", 0, "message"),
        ("checks", 0, "instances", 0, "problems", 2, "message"),
        ("checks", 1, "instances", 0, "problems", 0, "message"),
    ]
    assert check_message_paths(checks, ("checks",)) == expected
    assert check_message_paths(checks, ("prior_state", "checks")) == [("prior_state", *path) for path in expected]
    assert check_message_paths(None, ("checks",)) == []
    assert check_message_paths("not a list", ("checks",)) == []
    kept = _kept(_plan({"root_module": {}}), checks=checks)
    for path in expected:
        assert _reason(kept, path) == "configuration_value"
