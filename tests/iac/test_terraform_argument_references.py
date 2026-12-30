"""The arguments that refer to one other resource in a Terraform configuration, read from real plans."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.fields import IDENTIFIER_MAX_LENGTH
from iltero_schemas.models.common.size_limits import ADDRESS_MAX_LENGTH
from iltero_schemas.models.iac.tools.terraform import (
    MAX_ARGUMENTS_THAT_REFER_TO_A_RESOURCE,
    ArgumentThatRefersToAResource,
)
from iltero_schemas.models.iac.tools.terraform_argument_references import (
    ConfiguredReferences,
    arguments_that_refer_to_a_resource,
    check_arguments_that_refer_to_a_resource,
)
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY
from iltero_schemas.redaction.iac.plan import redact_plan
from tests.conftest import VECTORS

CASES: list[dict[str, Any]] = json.loads(
    (VECTORS / "arguments_that_refer_to_a_resource/iac/cases.json").read_text(encoding="utf-8")
)
CONTEXT: dict[str, Any] = json.loads((VECTORS / "contexts/iac/plan_resource.json").read_text(encoding="utf-8"))
UNKNOWN = {"__unknown": True, "reason": "known_after_deploy", "present": True}
REDACTED = {"__redacted": True, "reason": "configured_path", "present": True, "type": "string"}
KEY = "aws_kms_key.a"
UNKNOWN_IN_THE_KEY = {"arn": True, "id": True, "description": True, "endpoint": [{"name": True}], "settings": True}
ARN = [f"{KEY}.arn", KEY]


def _read(plan: dict[str, Any]) -> dict[str, list[dict[str, str | None]]]:
    configured = ConfiguredReferences(plan)
    return {
        entry["address"]: arguments_that_refer_to_a_resource(entry, configured) for entry in plan["resource_changes"]
    }


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_a_real_plan_gives_the_arguments_that_take_their_value_from_a_resource(case: dict[str, Any]) -> None:
    assert _read(case["plan"]) == case["arguments_that_refer_to_a_resource"]


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_kept_plan_gives_the_same_values_but_those_behind_a_sensitive_output(case: dict[str, Any]) -> None:
    kept = redact_plan("terraform", case["plan"], BUILT_IN_REDACTION_POLICY).tree
    given = {address: [] if "sensitive_output" in address else values for address, values in _expected(case)}
    assert _read(kept) == given


def _expected(case: dict[str, Any]) -> list[tuple[str, Any]]:
    return list(case["arguments_that_refer_to_a_resource"].items())


@pytest.mark.parametrize("place", ["variable", "output"])
def test_a_hidden_module_input_or_output_is_never_read_as_a_known_value(place: str) -> None:
    given = {"key": ARN, "on": ["random_id.x.hex", "random_id.x"]}
    call = _call(given, {"arn": ["var.on", "var.key"], "on": ["var.on"]})
    if place == "variable":
        call["expressions"]["on"] = REDACTED
        assert _group(["module.m.arn", "module.m"], module_calls={"m": call}) == []
    else:
        call["module"]["outputs"]["on"]["expression"] = REDACTED
        assert _group(["module.m.on", "module.m", *ARN], module_calls={"m": call}) == []


def _planned(address: str, **changes: Any) -> dict[str, Any]:
    change = {"actions": ["create"], "after": {}, "after_unknown": {}, **changes}
    return {"address": address, "mode": "managed", "change": change}


def _plan(root: dict[str, Any], *changes: dict[str, Any]) -> dict[str, Any]:
    key = {"address": KEY, "mode": "managed", "expressions": {}}
    root = {**root, "resources": [key, *root.get("resources", [])]}
    key_change = _planned(KEY, after_unknown=UNKNOWN_IN_THE_KEY)
    return {"resource_changes": [key_change, *changes], "configuration": {"root_module": root}}


def _group(references: Any, **modules: Any) -> list[dict[str, str | None]]:
    """What the key of a log group refers to, when its expression holds ``references``."""
    group = {"address": "x.g", "mode": "managed", "expressions": {"kms_key_id": {"references": references}}}
    entry = _planned("x.g", after_unknown={"kms_key_id": True})
    return arguments_that_refer_to_a_resource(
        entry, ConfiguredReferences(_plan({"resources": [group], **modules}, entry))
    )


def _from(attribute: str | None, address: str = KEY) -> list[dict[str, str | None]]:
    entry = {"argument": "kms_key_id", "configured_address": address, "resource_type": "aws_kms_key"}
    return [{**entry, "attribute": attribute}]


@pytest.mark.parametrize(
    ("references", "attribute"),
    [
        (ARN, "arn"),
        ([f"{KEY}.description", KEY], "description"),
        ([f'{KEY}["a.b]"].arn', f'{KEY}["a.b]"]', KEY], "arn"),
        ([f'{KEY}["a\\"]"].arn', f'{KEY}["a\\"]"]', KEY], "arn"),
        ([f"{KEY}.endpoint[0].name", f"{KEY}.endpoint[0]", f"{KEY}.endpoint", KEY], "endpoint[0].name"),
        ([KEY, "count.index"], None),
        ([KEY, "each.key"], None),
        ([f"{KEY}[0]", KEY], None),
    ],
)
def test_one_reference_gives_its_attribute(references: list[str], attribute: str | None) -> None:
    assert _group(references) == _from(attribute)


def test_an_attribute_the_plan_shows_is_never_given_as_not_shown() -> None:
    given = [
        entry for case in CASES for values in case["arguments_that_refer_to_a_resource"].values() for entry in values
    ]
    assert {entry["attribute"] for entry in given} == {"arn", "id", "description", "target_key_arn", None}
    assert _group([f"{KEY}[0].description", f"{KEY}[0]", KEY]) == _from("description")


@pytest.mark.parametrize(
    "references",
    [
        [*ARN, *ARN],
        [*ARN, KEY],
        [*ARN, f"{KEY}.id", KEY],
        [*ARN, "local.on"],
        [*ARN, "data.aws_region.now.name", "data.aws_region.now"],
        [*ARN, "each.value"],
        ["var.on", *ARN],
        [*ARN, "var.on"],
        ["path.module", *ARN],
        ["terraform.workspace", *ARN],
        ["count.index", *ARN],
        ["each.key", *ARN],
        [*ARN, "count.index"],
        ["count.index", KEY, "count.index"],
        [KEY, "count.index", "var.on"],
        [KEY, "count.index", "count.index"],
        [KEY, "var.at"],
        [f"{KEY}.policy", KEY],
        ["self.arn", "self"],
        ["aws_kms_key.not_in_the_plan.arn", "aws_kms_key.not_in_the_plan"],
        ["module.none.arn", "module.none"],
        ["module.none"],
        ["aws_kms_key"],
        [f"{KEY}[0", KEY],
        [".."],
        [],
        ["var.on"],
        [1],
        "text",
    ],
)
def test_an_expression_that_can_hold_another_value_gives_nothing(references: Any) -> None:
    assert _group(references) == []


def _call(given: dict[str, Any], outputs: dict[str, Any]) -> dict[str, Any]:
    out = {name: {"expression": {"references": each}} for name, each in outputs.items()}
    return {"expressions": {name: {"references": each} for name, each in given.items()}, "module": {"outputs": out}}


def test_a_value_is_followed_through_the_inputs_and_outputs_of_modules() -> None:
    passed = _call({"key": ARN}, {"arn": ["var.key"]})
    assert _group(["module.m.arn", "module.m"], module_calls={"m": passed}) == _from("arn")


def test_references_beside_a_constant_value_do_not_count() -> None:
    group = {"address": "x.g", "mode": "managed", "expressions": {"kms_key_id": {"references": ARN}}}
    entry = _planned("x.g", after_unknown={"kms_key_id": True})
    group["expressions"]["kms_key_id"]["constant_value"] = None  # type: ignore[index]
    assert arguments_that_refer_to_a_resource(entry, ConfiguredReferences(_plan({"resources": [group]}, entry))) == []


def test_a_repeated_module_named_as_a_whole_beside_one_of_its_outputs_is_another_reference() -> None:
    passed = _call({"key": ARN}, {"arn": ["var.key"]})
    assert _group(['module.m["a"].arn', 'module.m["a"]'], module_calls={"m": passed}) == _from("arn")
    assert _group(['module.m["a"].arn', 'module.m["a"]', "module.m"], module_calls={"m": passed}) == []


def test_a_long_chain_of_modules_is_followed_to_its_end() -> None:
    length = 5000
    calls = {f"m{n}": _call({"key": [f"module.m{n + 1}.arn"]}, {"arn": ["var.key"]}) for n in range(length)}
    calls[f"m{length}"] = _call({"key": ARN}, {"arn": ["var.key"]})
    assert _group(["module.m0.arn", "module.m0"], module_calls=calls) == _from("arn")


@pytest.mark.parametrize(
    ("given", "outputs"),
    [
        ({"key": ARN, "on": [f"{KEY}.id", KEY]}, {"arn": ["var.on", "var.key"]}),
        ({"key": ARN, "on": ["var.on"]}, {"arn": ["var.on", "var.key"]}),
        ({"other": ARN}, {"arn": ["var.key"]}),
        ({"key": ARN}, {"arn": ["var.key[0]", "var.key"]}),
        ({"key": ["module.m.arn", "module.m"]}, {"arn": ["var.key"]}),
        ({"key": ARN}, {"other": ["var.key"]}),
        ({"key": ["local.key"]}, {"arn": ["var.key"]}),
    ],
    ids=[
        "a condition not known yet",
        "a known condition",
        "a variable left to its default",
        "a part of an input",
        "a value of itself",
        "no such output",
        "a local value",
    ],
)
def test_a_step_through_a_module_that_can_change_the_value_gives_nothing(
    given: dict[str, Any], outputs: dict[str, Any]
) -> None:
    assert _group(["module.m.arn", "module.m"], module_calls={"m": _call(given, outputs)}) == []


def test_a_part_of_an_output_gives_nothing() -> None:
    passed = _call({"key": ARN}, {"key": ["var.key"]})
    references = ["module.m.key.arn", "module.m.key", "module.m"]
    assert _group(references, module_calls={"m": passed}) == []


def _block(written: Any, planned: Any, unknown: Any) -> list[dict[str, str | None]]:
    group = {"address": "x.g", "mode": "managed", "expressions": {"rule": written}}
    entry = _planned("x.g", after={"rule": planned}, after_unknown={"rule": unknown})
    return arguments_that_refer_to_a_resource(entry, ConfiguredReferences(_plan({"resources": [group]}, entry)))


def test_an_argument_in_a_block_is_given_when_the_code_and_the_plan_hold_the_block_once() -> None:
    written = {"key": {"references": ARN}}
    entry = [{"argument": "rule.key", "configured_address": KEY, "resource_type": "aws_kms_key", "attribute": "arn"}]
    assert _block([written], [{}], [{"key": True}]) == entry
    assert _block(written, {}, {"key": True}) == entry
    assert _block([written, written], [{}, {}], [{"key": True}, {"key": True}]) == []
    assert _block([written], [{}, {}], [{"key": True}, {"key": True}]) == []
    assert _block([written], [], True) == []


@pytest.mark.parametrize("actions", [["update"], ["delete", "create"], ["create", "delete"]])
def test_a_changed_or_replaced_resource_gives_its_arguments(actions: list[str]) -> None:
    group = {"address": "x.g", "mode": "managed", "expressions": {"kms_key_id": {"references": ARN}}}
    entry = _planned("x.g", actions=actions, after_unknown={"kms_key_id": True})
    assert arguments_that_refer_to_a_resource(
        entry, ConfiguredReferences(_plan({"resources": [group]}, entry))
    ) == _from("arn")


@pytest.mark.parametrize("change", [{"actions": ["delete"]}, {"actions": None}, {"after_unknown": {}}])
def test_a_removed_resource_or_a_known_value_gives_nothing(change: dict[str, Any]) -> None:
    group = {"address": "x.g", "mode": "managed", "expressions": {"kms_key_id": {"references": ARN}}}
    entry = _planned("x.g", **{"after_unknown": {"kms_key_id": True}, **change})
    assert arguments_that_refer_to_a_resource(entry, ConfiguredReferences(_plan({"resources": [group]}, entry))) == []


def test_a_resource_the_configuration_or_the_plan_does_not_name_gives_nothing() -> None:
    entry = _planned("x.g", after_unknown={"kms_key_id": True})
    assert arguments_that_refer_to_a_resource(entry, ConfiguredReferences({})) == []
    assert (
        arguments_that_refer_to_a_resource({**entry, "address": REDACTED}, ConfiguredReferences(_plan({}, entry))) == []
    )


def test_a_resource_whose_values_the_plan_shows_is_not_what_an_unknown_value_comes_from() -> None:
    group = {"address": "x.g", "mode": "managed", "expressions": {"kms_key_id": {"references": ARN}}}
    entry = _planned("x.g", after_unknown={"kms_key_id": True})
    plan = _plan({"resources": [group]}, entry)
    plan["resource_changes"][0]["change"].update(actions=["no-op"], after_unknown={})
    assert arguments_that_refer_to_a_resource(entry, ConfiguredReferences(plan)) == []


def test_a_name_too_long_to_list_is_left_out_and_the_list_has_a_limit() -> None:
    settings = f'{KEY}.settings["{{}}"]'
    longest = "a" * (IDENTIFIER_MAX_LENGTH - len('settings[""]'))
    assert _group([settings.format(longest), KEY]) == _from(f'settings["{longest}"]')
    assert _group([settings.format(f"{longest}a"), KEY]) == []
    assert ADDRESS_MAX_LENGTH > IDENTIFIER_MAX_LENGTH
    names = [f"a{number:03}" for number in range(MAX_ARGUMENTS_THAT_REFER_TO_A_RESOURCE + 1)]
    group = {"address": "x.g", "mode": "managed", "expressions": {name: {"references": ARN} for name in names}}
    entry = _planned("x.g", after_unknown=dict.fromkeys(names, True))
    values = arguments_that_refer_to_a_resource(entry, ConfiguredReferences(_plan({"resources": [group]}, entry)))
    assert [value["argument"] for value in values] == names[:-1]


def _context(values: list[Any], **after: Any) -> dict[str, Any]:
    document = copy.deepcopy(CONTEXT)
    resource = document["resource"]
    resource["after"] = {**(resource["after"] or {}), **after}
    resource["tool_data"]["arguments_that_refer_to_a_resource"] = values
    return document


VALUE = {"argument": "kms_key_id", "configured_address": KEY, "resource_type": "aws_kms_key", "attribute": "arn"}


@pytest.mark.parametrize("attribute", ["arn", None, REDACTED])
def test_an_input_lists_an_argument_whose_value_is_not_known_yet(attribute: Any) -> None:
    AssuranceContext.model_validate(_context([{**VALUE, "attribute": attribute}], kms_key_id=UNKNOWN))
    nested = {**VALUE, "argument": "rule.key"}
    AssuranceContext.model_validate(_context([nested], rule=[{"key": UNKNOWN}]))
    AssuranceContext.model_validate(_context([nested], rule={"key": UNKNOWN}))
    AssuranceContext.model_validate(_context([{**VALUE, "argument": REDACTED}]))
    AssuranceContext.model_validate(_context([{**VALUE, "configured_address": REDACTED}], kms_key_id=UNKNOWN))
    AssuranceContext.model_validate(_context([{**VALUE, "resource_type": REDACTED}], kms_key_id=UNKNOWN))


@pytest.mark.parametrize("hidden", [REDACTED, [REDACTED], [{"inner": REDACTED}]])
def test_an_argument_in_a_block_that_was_hidden_is_not_refused(hidden: Any) -> None:
    AssuranceContext.model_validate(_context([{**VALUE, "argument": "rule.inner.key"}], rule=hidden))


@pytest.mark.parametrize(("action", "accepted"), [("update", True), ("replace", True), ("no-op", False)])
def test_only_a_resource_the_plan_makes_or_changes_lists_an_argument(action: str, accepted: bool) -> None:
    data = AssuranceContext.model_validate(_context([VALUE], kms_key_id=UNKNOWN)).resource
    assert data is not None
    if accepted:
        check_arguments_that_refer_to_a_resource(data.tool_data, action, {"kms_key_id": UNKNOWN})  # type: ignore[arg-type]
        return
    with pytest.raises(ValueError, match="does not create, replace or change the resource"):
        check_arguments_that_refer_to_a_resource(data.tool_data, action, {"kms_key_id": UNKNOWN})  # type: ignore[arg-type]


@pytest.mark.parametrize("address", ["module.keys.aws_kms_key.a", "module.a.module.b.aws_kms_key.a"])
def test_the_address_of_a_resource_in_a_module_names_its_type(address: str) -> None:
    ArgumentThatRefersToAResource.model_validate({**VALUE, "configured_address": address})


@pytest.mark.parametrize(
    "address",
    ["aws_s3_bucket.a", "aws_kms_key", "aws_kms_key.a[0]", "aws_kms_key.a.arn", "keys.aws_kms_key.a", "aws_kms_key."],
)
def test_an_address_that_does_not_name_the_type_is_refused(address: str) -> None:
    with pytest.raises(ValidationError, match="names its type, and no instance key"):
        ArgumentThatRefersToAResource.model_validate({**VALUE, "configured_address": address})


@pytest.mark.parametrize(
    "after", [{"kms_key_id": "known"}, {"kms_key_id": None}, {}, {"kms_key_id": [UNKNOWN]}, {"kms_key_id": {}}]
)
def test_an_input_that_lists_an_argument_with_a_planned_value_is_refused(after: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="listed only when its whole planned value is known only after"):
        AssuranceContext.model_validate(_context([VALUE], **after))


def test_an_input_that_lists_an_argument_twice_or_out_of_order_is_refused() -> None:
    other = {**VALUE, "argument": "a"}
    for values in ([VALUE, VALUE], [VALUE, other]):
        with pytest.raises(ValidationError, match="refer to another resource are sorted and named once"):
            AssuranceContext.model_validate(_context(values, kms_key_id=UNKNOWN, a=UNKNOWN))
