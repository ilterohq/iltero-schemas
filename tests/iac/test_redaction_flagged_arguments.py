"""An argument the tool flags sensitive, or one of a resource the plan does not plan, hides its fixed values and keeps
what it refers to; text under a name an author chose is still judged."""

from __future__ import annotations

from typing import Any

import pytest

from iltero_schemas.models.common.redaction import is_redaction_marker
from iltero_schemas.models.iac.plan_relations import plan_configures
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY, NAMES_NOT_TESTED_AS_CREDENTIAL_KEYS
from iltero_schemas.redaction.common.problems import redaction_problems
from iltero_schemas.redaction.iac.plan import redact_plan
from iltero_schemas.redaction.iac.terraform import plan_reading

BUCKET = "aws_s3_bucket.logs"
BLOCK = "aws_s3_bucket_public_access_block.logs"
REGION_TEXT = "eu-west-1"


def _plan(arguments: dict[str, Any], flagged: dict[str, Any] | None = None, planned: bool = True) -> dict[str, Any]:
    """The bucket and a block configuring it, with ``arguments`` on the block; ``flagged`` is what the tool marks
    sensitive on the block."""
    change: dict[str, Any] = {"actions": ["create"], "before": None, "after": {}, "after_sensitive": flagged or {}}
    planned_changes = [{"address": BUCKET, "mode": "managed", "change": change}]
    if planned:
        planned_changes.append({"address": BLOCK, "mode": "managed", "change": change})
    return {
        "format_version": "1.2",
        "resource_changes": planned_changes,
        "configuration": {
            "root_module": {
                "resources": [
                    {"address": BUCKET, "mode": "managed", "expressions": {}},
                    {"address": BLOCK, "mode": "managed", "expressions": arguments},
                ]
            }
        },
    }


def _kept(plan: dict[str, Any]) -> dict[str, Any]:
    kept: dict[str, Any] = redact_plan("terraform", plan, BUILT_IN_REDACTION_POLICY).tree
    return kept


def _arguments(kept: dict[str, Any]) -> dict[str, Any]:
    arguments: dict[str, Any] = kept["configuration"]["root_module"]["resources"][1]["expressions"]
    return arguments


BUCKET_REFERENCES = {"references": [f"{BUCKET}.id", BUCKET]}


def test_a_flagged_argument_keeps_what_it_refers_to_so_the_relation_is_the_same_as_written_and_as_kept() -> None:
    plan = _plan({"bucket": BUCKET_REFERENCES}, flagged={"bucket": True})
    kept = _kept(plan)
    assert _arguments(kept)["bucket"] == BUCKET_REFERENCES
    assert plan_configures(plan) == {BUCKET: [BLOCK]}
    assert plan_configures(kept) == plan_configures(plan)


def test_a_flagged_argument_hides_the_fixed_value_it_holds_with_the_reason_declared_sensitive() -> None:
    kept = _kept(_plan({"bucket": {"constant_value": "logs"}}, flagged={"bucket": True}))
    marker = _arguments(kept)["bucket"]["constant_value"]
    assert is_redaction_marker(marker)
    assert marker["reason"] == "declared_sensitive"


def test_a_flagged_nested_block_hides_its_constants_and_an_ordinary_constant_elsewhere_stays_readable() -> None:
    arguments = {
        "rule": [{"bucket": BUCKET_REFERENCES, "kind": {"constant_value": "aes256"}}],
        "region": {"constant_value": REGION_TEXT},
    }
    kept = _arguments(_kept(_plan(arguments, flagged={"rule": [{"kind": True}]})))
    assert kept["rule"][0]["bucket"] == BUCKET_REFERENCES
    assert kept["rule"][0]["kind"]["constant_value"]["reason"] == "declared_sensitive"
    assert is_redaction_marker(kept["region"]["constant_value"])
    assert kept["region"]["constant_value"]["reason"] == "configuration_value"


def test_a_flagged_constant_is_not_taken_as_a_sensitive_string_so_the_same_text_elsewhere_follows_its_own_rules() -> (
    None
):
    plan = _plan({"rule": [{"kind": {"constant_value": REGION_TEXT}}]}, flagged={"rule": [{"kind": True}]})
    plan["variables"] = {"region": {"value": REGION_TEXT}}
    kept = _kept(plan)
    assert _arguments(kept)["rule"][0]["kind"]["constant_value"]["reason"] == "declared_sensitive"
    assert kept["variables"]["region"]["value"]["reason"] == "configuration_value"


def test_an_unplanned_resource_keeps_what_its_arguments_refer_to_and_hides_its_fixed_values() -> None:
    plan = _plan({"bucket": BUCKET_REFERENCES, "tier": {"constant_value": "gold"}}, planned=False)
    kept = _kept(plan)
    assert _arguments(kept)["bucket"] == BUCKET_REFERENCES
    assert _arguments(kept)["tier"]["constant_value"]["reason"] == "unplanned_configuration"
    assert plan_configures(kept) == plan_configures(plan) == {}


def test_a_record_whose_resource_address_is_hidden_has_no_redaction_problem_for_its_kept_plan() -> None:
    hidden = "a-key-that-is-also-a-sensitive-string"
    address = f'aws_s3_bucket.logs["{hidden}"]'
    change: dict[str, Any] = {
        "actions": ["create"],
        "before": None,
        "after": {"name": hidden},
        "after_sensitive": {"name": True},
    }
    plan = {
        "format_version": "1.2",
        "resource_changes": [{"address": address, "mode": "managed", "change": change}],
        "configuration": {
            "root_module": {
                "resources": [
                    {
                        "address": BUCKET,
                        "mode": "managed",
                        "expressions": {"bucket": BUCKET_REFERENCES, "tier": {"constant_value": "gold"}},
                    }
                ]
            }
        },
    }
    kept = _kept(plan)
    assert is_redaction_marker(kept["resource_changes"][0]["address"])
    marks, anchors, names, shown_settings = plan_reading(kept)
    assert (
        redaction_problems(
            BUILT_IN_REDACTION_POLICY, kept, marks=marks, anchors=anchors, names=names, shown_settings=shown_settings
        ).count
        == 0
    )
    assert kept["configuration"]["root_module"]["resources"][0]["expressions"]["bucket"] == BUCKET_REFERENCES


@pytest.mark.parametrize("name", ["secrets", "db_password", "token", "constant_value"])
@pytest.mark.parametrize("kind", ["module", "variable", "output", "argument"])
def test_plain_text_under_each_kind_of_name_is_hidden_or_reported(name: str, kind: str) -> None:
    holders = {
        "module": {"module_calls": {name: "a plain text value"}},
        "variable": {"variables": {name: "a plain text value"}},
        "output": {"outputs": {name: "a plain text value"}},
        "argument": {"resources": [{"address": BUCKET, "mode": "managed", "expressions": {name: "a plain text"}}]},
    }
    plan = {"format_version": "1.2", "resource_changes": [], "configuration": {"root_module": holders[kind]}}
    kept = _kept(plan)
    held = kept["configuration"]["root_module"]
    value = (
        held["resources"][0]["expressions"][name]
        if kind == "argument"
        else held[{"module": "module_calls", "variable": "variables", "output": "outputs"}[kind]][name]
    )
    if is_redaction_marker(value):
        assert value["reason"] == "deny_key"
        return
    marks, anchors, names, shown_settings = plan_reading(kept)
    assert (
        redaction_problems(
            BUILT_IN_REDACTION_POLICY, kept, marks=marks, anchors=anchors, names=names, shown_settings=shown_settings
        ).count
        == 0
    )
    assert value == "a plain text value" or value == "a plain text"


def test_each_kind_of_name_the_policy_lists_is_one_the_walk_finds_and_each_it_finds_is_listed() -> None:
    arguments = {"a": {"references": ["var.x"]}}
    module = {
        "variables": {"v": {"default": 1}},
        "outputs": {"o": {"expression": {"references": ["var.v"]}}},
        "resources": [{"address": BUCKET, "mode": "managed", "expressions": arguments}],
    }
    plan = {
        "variables": {"r": {"value": 1}},
        "configuration": {
            "root_module": {
                "variables": {"r": {}},
                "module_calls": {"m": {"module": module, "expressions": arguments}},
            },
        },
    }
    _marks, _anchors, names, _settings = plan_reading(plan)
    kinds = set()
    for path in names:
        parent = "root_variables" if path[0] == "variables" else str(path[-2]) if len(path) > 1 else ""
        kinds.add(
            {
                "root_variables": (
                    "the name of a root variable the configuration declares, among the values a plan was run with"
                ),
                "module_calls": "the name of a module call",
                "variables": "the name of a variable",
                "outputs": "the name of an output",
                "expressions": "the name of an argument of a resource or a module call",
            }[parent]
        )
    assert kinds == set(NAMES_NOT_TESTED_AS_CREDENTIAL_KEYS)
