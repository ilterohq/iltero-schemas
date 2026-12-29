"""The settings named like a credential that redaction shows: only one of their public words, only on their types."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from iltero_schemas.models.common.redaction import is_redaction_marker
from iltero_schemas.redaction.common.paths import parse_path
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY, RedactionPolicy
from iltero_schemas.redaction.common.problems import redaction_problems
from iltero_schemas.redaction.common.shown_settings import SHOWN_SETTINGS, shown_settings_in
from iltero_schemas.redaction.common.words import key_is_denied
from iltero_schemas.redaction.iac.plan import redact_plan
from iltero_schemas.redaction.iac.state import redact_state
from iltero_schemas.redaction.iac.terraform import plan_reading

TOKENS = {"metadata_options": [{"http_tokens": "required", "http_endpoint": "enabled"}]}


def _plan(resource_type: str, values: Any, **flags: Any) -> dict[str, Any]:
    """A plan that updates one resource from ``values`` to ``values``, in every place a plan holds them."""
    address = f"{resource_type}.this"
    held = {"address": address, "type": resource_type, "values": values, "sensitive_values": {}}
    change = {"actions": ["update"], "before": values, "after": values, **flags}
    entry = {"address": address, "type": resource_type, "change": change}
    return copy.deepcopy(
        {
            "resource_changes": [entry],
            "resource_drift": [entry],
            "deferred_changes": [{"reason": "x", "resource_change": entry}],
            "planned_values": {"root_module": {"child_modules": [{"resources": [held]}]}},
            "prior_state": {"values": {"root_module": {"resources": [held]}}},
        }
    )


def _kept(plan: dict[str, Any], policy: RedactionPolicy = BUILT_IN_REDACTION_POLICY) -> dict[str, Any]:
    tree: dict[str, Any] = redact_plan("terraform", plan, policy).tree
    return tree


def _after(plan: dict[str, Any], policy: RedactionPolicy = BUILT_IN_REDACTION_POLICY) -> Any:
    return _kept(plan, policy)["resource_changes"][0]["change"]["after"]


@pytest.mark.parametrize(
    ("resource_type", "path", "word"),
    [
        (kind, setting.path.text, word)
        for setting in SHOWN_SETTINGS
        for kind in setting.resource_types
        for word in setting.words
    ],
)
def test_every_word_of_a_setting_is_shown_wherever_a_plan_holds_it(resource_type: str, path: str, word: str) -> None:
    values = {"authorization": word} if path == "authorization" else {"metadata_options": [{"http_tokens": word}]}
    plan = _plan(resource_type, values)
    kept = _kept(plan)
    assert kept == plan
    reading = plan_reading(kept)
    found = redaction_problems(
        BUILT_IN_REDACTION_POLICY,
        kept,
        marks=reading.marks,
        anchors=reading.anchors,
        names=reading.names,
        shown_settings=reading.shown_settings,
    )
    assert found.count == 0


def test_each_setting_is_one_redaction_would_hide_by_its_name() -> None:
    assert all(key_is_denied(str(setting.path.segments[-1])) for setting in SHOWN_SETTINGS)


@pytest.mark.parametrize(
    ("resource_type", "values", "path"),
    [
        ("aws_instance", {"metadata_options": [{"http_tokens": "Required"}]}, ("metadata_options", 0, "http_tokens")),
        ("aws_instance", {"metadata_options": [{"http_tokens": "s3cr3t"}]}, ("metadata_options", 0, "http_tokens")),
        ("aws_instance", {"metadata_options": [{"http_tokens": ["required"]}]}, ("metadata_options", 0, "http_tokens")),
        ("aws_instance", {"metadata_options": {"http_tokens": "required"}}, ("metadata_options", "http_tokens")),
        ("aws_instance", {"http_tokens": "required"}, ("http_tokens",)),
        ("aws_instance", {"other": [{"http_tokens": "required"}]}, ("other", 0, "http_tokens")),
        ("aws_instance", {"authorization": "NONE"}, ("authorization",)),
        ("aws_s3_bucket", TOKENS, ("metadata_options", 0, "http_tokens")),
        ("aws_api_gateway_method", {"authorization": "Bearer abc"}, ("authorization",)),
        ("aws_api_gateway_method", {"request": {"authorization": "NONE"}}, ("request", "authorization")),
        ("aws_api_gateway_integration", {"authorization": "NONE"}, ("authorization",)),
    ],
)
def test_any_other_value_path_or_type_stays_hidden(resource_type: str, values: Any, path: tuple[Any, ...]) -> None:
    value = _after(_plan(resource_type, values))
    for key in path:
        value = value[key]
    assert is_redaction_marker(value) and value["reason"] == "deny_key"


def test_a_setting_the_tool_marks_sensitive_stays_hidden() -> None:
    flags = {"after_sensitive": {"metadata_options": [{"http_tokens": True}]}}
    after = _after(_plan("aws_instance", TOKENS, **flags))
    assert after["metadata_options"][0]["http_tokens"]["reason"] == "declared_sensitive"


def test_a_setting_equal_to_a_sensitive_string_stays_hidden() -> None:
    flags = {"after_sensitive": {"other": True}}
    after = _after(_plan("aws_instance", {**TOKENS, "other": "required"}, **flags))
    assert after["metadata_options"][0]["http_tokens"]["reason"] == "sensitive_value_reuse"


def test_a_setting_a_project_hides_stays_hidden() -> None:
    policy = RedactionPolicy((parse_path("metadata_options[*].http_tokens"),), ())
    after = _after(_plan("aws_instance", TOKENS), policy)
    assert after["metadata_options"][0]["http_tokens"]["reason"] == "configured_path"


def test_a_setting_is_hidden_when_its_resource_type_is() -> None:
    """A reader of the kept plan then could not tell the setting, and would find a value named like a credential."""
    flags = {"after_sensitive": {"other": True}}
    kept = _kept(_plan("aws_instance", {**TOKENS, "other": "aws_instance"}, **flags))
    entry = kept["resource_changes"][0]
    assert is_redaction_marker(entry["type"])
    assert entry["change"]["after"]["metadata_options"][0]["http_tokens"]["reason"] == "deny_key"


def test_a_setting_not_known_yet_carries_the_unknown_marker() -> None:
    values = {"metadata_options": [{"http_endpoint": "enabled"}]}
    plan = _plan("aws_instance", values, after_unknown={"metadata_options": [{"http_tokens": True}]})
    assert _after(plan)["metadata_options"][0]["http_tokens"]["reason"] == "known_after_deploy"


def test_a_state_shows_the_same_settings() -> None:
    resource = {
        "address": "aws_instance.this",
        "mode": "managed",
        "type": "aws_instance",
        "name": "this",
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "schema_version": 1,
        "values": TOKENS,
        "sensitive_values": {},
    }
    state = {"format_version": "1.0", "values": {"root_module": {"resources": [resource]}}}
    assert redact_state("terraform", state, BUILT_IN_REDACTION_POLICY).tree == state


@pytest.mark.parametrize("resource_type", [None, 1, {"__redacted": True}])
def test_a_resource_whose_type_is_not_text_has_no_shown_setting(resource_type: Any) -> None:
    assert shown_settings_in(resource_type, TOKENS, ()) == {}


def test_the_policy_names_every_shown_setting() -> None:
    assert BUILT_IN_REDACTION_POLICY.as_dict()["shown_settings"] == [
        {
            "resource_types": ["aws_api_gateway_method"],
            "path": "authorization",
            "words": ["AWS_IAM", "COGNITO_USER_POOLS", "CUSTOM", "NONE"],
        },
        {
            "resource_types": [
                "aws_instance",
                "aws_launch_configuration",
                "aws_launch_template",
                "aws_spot_instance_request",
            ],
            "path": "metadata_options[*].http_tokens",
            "words": ["optional", "required"],
        },
    ]
