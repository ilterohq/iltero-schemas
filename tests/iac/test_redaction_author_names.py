"""A name an author chose in a plan's configuration is never tested as a credential's key, so what is called ``secrets``
or ``token`` keeps its place, its resources and their references; the values below it are judged as usual."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.models.common.redaction import is_redaction_marker
from iltero_schemas.models.iac.plan_relations import plan_configures
from iltero_schemas.redaction.common.apply import RedactionError
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY, NAMES_NOT_TESTED_AS_CREDENTIAL_KEYS
from iltero_schemas.redaction.common.problems import redaction_problems
from iltero_schemas.redaction.iac.plan import redact_plan
from iltero_schemas.redaction.iac.terraform import plan_reading
from tests.conftest import VECTORS

NAMES = ["secrets", "db_password", "token", "constant_value"]
PLAN_CASES = json.loads((VECTORS / "redaction" / "iac" / "plan_cases.json").read_text(encoding="utf-8"))["cases"]


def _plan(name: str) -> dict[str, Any]:
    """A plan with a module, a module input, a variable and an output called ``name``, and a resource argument called
    ``secret_id``."""
    module = {
        "variables": {name: {"default": "a-default-value", "description": "what it is"}},
        "outputs": {name: {"expression": {"constant_value": "an-output-value"}, "description": "what it is"}},
        "resources": [
            {
                "address": "aws_s3_bucket.logs",
                "mode": "managed",
                "expressions": {"secret_id": {"constant_value": "an-argument-value"}},
            },
            {
                "address": "aws_s3_bucket_public_access_block.logs",
                "mode": "managed",
                "expressions": {
                    "bucket": {"references": ["aws_s3_bucket.logs.id", "aws_s3_bucket.logs"]},
                    "secret_id": {"references": ["aws_s3_bucket.logs.arn"]},
                },
            },
        ],
    }
    call = {
        "source": "./module",
        "expressions": {name: {"constant_value": "an-input-value"}, "other": {"references": ["var.other"]}},
        "module": module,
    }
    changes = [
        {
            "address": f"module.{name}.{kind}.logs",
            "mode": "managed",
            "change": {"actions": ["create"], "before": None, "after": {}},
        }
        for kind in ("aws_s3_bucket", "aws_s3_bucket_public_access_block")
    ]
    return {
        "format_version": "1.2",
        "resource_changes": changes,
        "configuration": {"root_module": {"module_calls": {name: call}}},
    }


def _kept(plan: dict[str, Any]) -> dict[str, Any]:
    kept: dict[str, Any] = redact_plan("terraform", plan, BUILT_IN_REDACTION_POLICY).tree
    return kept


@pytest.mark.parametrize("name", NAMES)
def test_a_module_and_what_it_holds_keep_their_names_whatever_the_name_is(name: str) -> None:
    kept = _kept(_plan(name))
    call = kept["configuration"]["root_module"]["module_calls"][name]
    assert call["source"] == "./module"
    assert call["expressions"]["other"] == {"references": ["var.other"]}
    module = call["module"]
    assert set(module["variables"]) == set(module["outputs"]) == {name}
    assert module["variables"][name]["description"] == "what it is"
    assert [resource["address"] for resource in module["resources"]] == [
        "aws_s3_bucket.logs",
        "aws_s3_bucket_public_access_block.logs",
    ]
    assert module["resources"][1]["expressions"]["secret_id"] == {"references": ["aws_s3_bucket.logs.arn"]}


@pytest.mark.parametrize("name", NAMES)
def test_the_fixed_values_and_the_default_under_such_names_are_hidden(name: str) -> None:
    kept = _kept(_plan(name))
    call = kept["configuration"]["root_module"]["module_calls"][name]
    module = call["module"]
    hidden = [
        call["expressions"][name]["constant_value"],
        module["variables"][name]["default"],
        module["outputs"][name]["expression"]["constant_value"],
        module["resources"][0]["expressions"]["secret_id"]["constant_value"],
    ]
    assert all(is_redaction_marker(value) for value in hidden)
    assert {value["reason"] for value in hidden} == {"configuration_value"}


@pytest.mark.parametrize("name", NAMES)
def test_the_resources_that_configure_each_other_are_the_same_on_the_plan_as_written_and_as_kept(name: str) -> None:
    plan = _plan(name)
    written = plan_configures(plan)
    bucket = f"module.{name}.aws_s3_bucket.logs"
    assert written == {bucket: [f"module.{name}.aws_s3_bucket_public_access_block.logs"]}
    assert plan_configures(_kept(plan)) == written


@pytest.mark.parametrize("name", NAMES)
def test_the_kept_plan_holds_nothing_the_policy_would_hide_again(name: str) -> None:
    kept = _kept(_plan(name))
    marks, anchors, names, shown_settings = plan_reading(kept)
    found = redaction_problems(
        BUILT_IN_REDACTION_POLICY, kept, marks=marks, anchors=anchors, names=names, shown_settings=shown_settings
    )
    assert found.count == 0


def test_the_names_of_a_plan_are_those_of_modules_variables_outputs_and_the_arguments_of_resources_and_modules() -> (
    None
):
    _marks, _anchors, names, _settings = plan_reading(_plan("secrets"))
    root = ("configuration", "root_module", "module_calls", "secrets")
    inside = (*root, "module")
    assert set(names) == {
        root,
        (*root, "expressions", "secrets"),
        (*root, "expressions", "other"),
        (*inside, "variables", "secrets"),
        (*inside, "outputs", "secrets"),
        (*inside, "resources", 0, "expressions", "secret_id"),
        (*inside, "resources", 1, "expressions", "bucket"),
        (*inside, "resources", 1, "expressions", "secret_id"),
    }
    assert len(NAMES_NOT_TESTED_AS_CREDENTIAL_KEYS) == 5


def test_a_key_below_a_name_is_still_tested_as_a_credential_key() -> None:
    plan = _plan("secrets")
    arguments = plan["configuration"]["root_module"]["module_calls"]["secrets"]["module"]["resources"][0]["expressions"]
    arguments["secret_id"] = [{"password": "a plain text value"}]
    kept = _kept(plan)
    nested = kept["configuration"]["root_module"]["module_calls"]["secrets"]["module"]["resources"][0]["expressions"]
    assert nested["secret_id"][0]["password"]["reason"] == "deny_key"


def test_a_name_shaped_like_a_credential_value_is_still_refused() -> None:
    plan = _plan("secrets")
    calls = plan["configuration"]["root_module"]["module_calls"]
    calls["AKIAIOSFODNN7EXAMPLE"] = calls.pop("secrets")
    with pytest.raises(RedactionError, match="shaped like a credential"):
        _kept(plan)


def test_the_sample_plan_with_a_module_named_secrets_keeps_its_relations_when_kept() -> None:
    case = next(case for case in PLAN_CASES if case["name"].endswith("module_named_secrets"))
    written = plan_configures(case["plan"])
    assert written
    assert plan_configures(case["kept_plan"]) == written


def _plan_with_root_variable(name: str) -> dict[str, Any]:
    return {
        "format_version": "1.2",
        "variables": {name: {"value": "a-plain-text-value"}},
        "configuration": {"root_module": {"variables": {name: {"description": "what it is"}}}},
    }


@pytest.mark.parametrize("name", ["db_password", "secrets", "token"])
def test_a_root_variable_keeps_its_name_and_its_value_is_hidden(name: str) -> None:
    kept = _kept(_plan_with_root_variable(name))
    assert set(kept["variables"]) == {name}
    assert is_redaction_marker(kept["variables"][name]["value"])
    assert kept["variables"][name]["value"]["reason"] == "configuration_value"


def test_the_names_of_a_plan_include_each_root_variable() -> None:
    _marks, _anchors, names, _settings = plan_reading(_plan_with_root_variable("db_password"))
    assert ("variables", "db_password") in names


def test_a_root_variable_holding_an_object_is_hidden_whole_whatever_its_keys_are_called() -> None:
    plan = _plan_with_root_variable("db_password")
    plan["variables"]["db_password"]["value"] = {"password": "a-plain-text-value", "list": [{"token": "another-value"}]}
    value = _kept(plan)["variables"]["db_password"]["value"]
    assert is_redaction_marker(value)
    assert value["reason"] == "configuration_value"


def test_a_sensitive_root_variable_keeps_its_name_and_its_string_is_hidden_wherever_it_appears() -> None:
    plan = _plan_with_root_variable("db_password")
    plan["configuration"]["root_module"]["variables"]["db_password"]["sensitive"] = True
    plan["resource_changes"] = [
        {
            "address": "aws_db_instance.main",
            "mode": "managed",
            "change": {"actions": ["create"], "before": None, "after": {"comment": "a-plain-text-value"}},
        }
    ]
    kept = _kept(plan)
    assert kept["variables"]["db_password"]["value"]["reason"] == "declared_sensitive"
    assert "a-plain-text-value" not in json.dumps(kept)


def test_a_root_variable_named_like_a_credential_value_is_still_refused() -> None:
    with pytest.raises(RedactionError, match="shaped like a credential"):
        _kept(_plan_with_root_variable("AKIAIOSFODNN7EXAMPLE"))


def test_a_root_variable_the_configuration_does_not_declare_is_hidden_whole_as_before() -> None:
    plan = _plan_with_root_variable("db_password")
    plan["configuration"]["root_module"]["variables"] = {}
    kept = _kept(plan)
    assert is_redaction_marker(kept["variables"]["db_password"])
    assert kept["variables"]["db_password"]["reason"] == "deny_key"
