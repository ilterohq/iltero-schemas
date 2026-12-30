"""The arguments a Terraform configuration leaves out, read from real plans of each provider version."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.assertions.paths import SHIPPED_DOCUMENTS
from iltero_schemas.ast import parse
from iltero_schemas.compiler import compile
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.iac.tools.terraform_arguments import (
    ARGUMENTS_READ_AS_LEFT_OUT,
    arguments_left_out,
    configured_arguments,
)
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY
from iltero_schemas.redaction.iac.plan import redact_plan
from tests.conftest import VECTORS, evaluate_with_opa

CASES: list[dict[str, Any]] = json.loads((VECTORS / "arguments_left_out/iac/cases.json").read_text(encoding="utf-8"))
UNKNOWN = {"__unknown": True, "reason": "known_after_deploy", "present": True}
AWS = "registry.terraform.io/hashicorp/aws"
NO_OPEN_SSH_OR_RDP = "ILT.IAC.RESOURCE.AWS.EC2.NO_OPEN_SSH_OR_RDP"


def _read(plan: dict[str, Any]) -> dict[str, list[str]]:
    configured = configured_arguments(plan)
    return {entry["address"]: arguments_left_out(entry, configured) for entry in plan["resource_changes"]}


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_a_real_plan_gives_the_arguments_its_code_leaves_out(case: dict[str, Any]) -> None:
    assert _read(case["plan"]) == case["arguments_left_out"]


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_kept_plan_gives_the_same_arguments(case: dict[str, Any]) -> None:
    kept = redact_plan("terraform", case["plan"], BUILT_IN_REDACTION_POLICY).tree
    assert _read(kept) == case["arguments_left_out"]


def test_each_listed_argument_has_a_real_plan_with_a_dynamic_block_not_known_yet() -> None:
    """For each resource type and each provider version tried."""
    for source, resource_type in ARGUMENTS_READ_AS_LEFT_OUT:
        assert source == AWS
        for version in ("5_100_0", "6_69_1"):
            shown = [
                entry["change"]["after_unknown"]["ingress"]
                for case in CASES
                if case["name"].endswith(version)
                for entry in case["plan"]["resource_changes"]
                if entry["type"] == resource_type and entry["name"] == "dynamic_unknown"
            ]
            assert shown and all(isinstance(value, list) for value in shown)


def _entry(**changes: Any) -> dict[str, Any]:
    entry = {
        "address": 'module.m["a"].aws_security_group.g[0]',
        "type": "aws_security_group",
        "provider_name": AWS,
        "change": {"actions": ["create"], "after_unknown": {"ingress": True}},
    }
    return {**entry, **changes}


def _change(**changes: Any) -> dict[str, Any]:
    return {"actions": ["create"], "after_unknown": {"ingress": True}, **changes}


def _plan(resource: Any) -> dict[str, Any]:
    module = {"resources": [resource]}
    return {"configuration": {"root_module": {"module_calls": {"m": {"module": module}}}}}


GROUP = {"address": "aws_security_group.g"}
REDACTED = {"__redacted": True, "reason": "configured_path", "type": "string"}


@pytest.mark.parametrize("actions", [["create"], ["delete", "create"], ["create", "delete"]])
def test_a_new_or_replaced_group_whose_code_gives_no_ingress_leaves_it_out(actions: list[str]) -> None:
    entry = _entry(change=_change(actions=actions))
    assert arguments_left_out(entry, configured_arguments(_plan(GROUP))) == ["ingress"]


def test_a_resource_with_no_arguments_at_all_leaves_out_its_ingress() -> None:
    assert arguments_left_out(_entry(), configured_arguments(_plan(GROUP))) == ["ingress"]


@pytest.mark.parametrize(
    "configured",
    [None, {}, _plan(None), _plan({"address": 1}), _plan({**GROUP, "expressions": []}), {"configuration": 1}],
)
def test_nothing_is_read_when_the_configuration_does_not_show_the_resource(configured: Any) -> None:
    assert arguments_left_out(_entry(), configured_arguments(configured)) == []


@pytest.mark.parametrize(
    "changes",
    [
        {"type": "aws_instance"},
        {"provider_name": "registry.terraform.io/another/aws"},
        {"provider_name": "registry.opentofu.org/hashicorp/aws"},
        {"provider_name": None},
        {"type": REDACTED},
        {"address": REDACTED},
        {"change": None},
        {"change": {}},
        {"change": _change(actions=REDACTED)},
        {"change": _change(actions=["update"])},
        {"change": _change(actions=["no-op"])},
        {"change": _change(after_unknown=True)},
        {"change": _change(after_unknown={"ingress": [{}]})},
        {"change": _change(after_unknown={"ingress": False})},
        {"address": "module.other.aws_security_group.g"},
    ],
)
def test_nothing_is_read_for_another_type_provider_or_value(changes: dict[str, Any]) -> None:
    assert arguments_left_out(_entry(**changes), configured_arguments(_plan(GROUP))) == []


def _context(left_out: list[str], ingress: Any) -> dict[str, Any]:
    """The input of a new security group."""
    text = (VECTORS / "contexts/iac/plan_resource_of_a_new_group_whose_code_gives_no_ingress.json").read_text("utf-8")
    context: dict[str, Any] = json.loads(text)
    context["resource"]["tool_data"]["arguments_left_out"] = left_out
    context["resource"]["after"]["ingress"] = copy.deepcopy(ingress)
    return context


OPEN_RULE = {
    "cidr_blocks": ["0.0.0.0/0"],
    "ipv6_cidr_blocks": [],
    "protocol": "tcp",
    "from_port": 22,
    "to_port": 22,
}


@pytest.mark.parametrize(
    ("left_out", "ingress", "status"),
    [
        (["ingress"], UNKNOWN, "pass"),
        ([], UNKNOWN, "unknown"),
        ([], [{**OPEN_RULE, "cidr_blocks": UNKNOWN}], "unknown"),
        ([], [{key: UNKNOWN for key in OPEN_RULE}], "unknown"),
        ([], [OPEN_RULE], "fail"),
        ([], [], "pass"),
    ],
)
def test_the_open_port_check_passes_a_new_group_only_when_its_code_gives_no_ingress(
    left_out: list[str], ingress: Any, status: str, opa: Path, capabilities: Path, tmp_path: Path
) -> None:
    context = _context(left_out, ingress)
    AssuranceContext.model_validate(context)
    module = compile(parse(SHIPPED_DOCUMENTS[NO_OPEN_SSH_OR_RDP].read_text(encoding="utf-8")))
    policy = tmp_path / "policy.rego"
    policy.write_bytes(module.source)
    result = evaluate_with_opa(opa, capabilities, policy, module.package, context)
    assert result["status"] == status
    if left_out:
        assert "resource.tool_data.arguments_left_out" in json.dumps(result["observations"])


@pytest.mark.parametrize(
    "ingress", [None, [], [OPEN_RULE], {"__redacted": True, "reason": "configured_path", "type": "array"}]
)
def test_an_input_that_shows_the_value_of_an_argument_it_lists_as_left_out_is_refused(ingress: Any) -> None:
    """As an input made after the deployment does, which holds the group's real rules."""
    with pytest.raises(ValidationError, match="listed only when its whole planned value is known only"):
        AssuranceContext.model_validate(_context(["ingress"], ingress))


@pytest.mark.parametrize(
    ("left_out", "message"),
    [
        (["egress"], "the contract does not list that argument"),
        (["egress", "ingress"], "the contract does not list that argument"),
        (["ingress", "ingress"], "sorted and named once"),
    ],
)
def test_an_input_lists_only_the_arguments_the_contract_reads_as_left_out(left_out: list[str], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        AssuranceContext.model_validate(_context(left_out, UNKNOWN))


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"type": "aws_instance"}, "the contract does not list that argument"),
        ({"action": "update"}, "does not create or replace the resource"),
        ({"action": "no-op"}, "does not create or replace the resource"),
        ({"action": "delete"}, "does not create or replace the resource"),
    ],
)
def test_an_argument_is_left_out_only_of_a_new_or_replaced_resource_of_a_listed_type(
    changes: dict[str, str], message: str
) -> None:
    context = _context(["ingress"], UNKNOWN)
    context["resource"].update(changes)
    with pytest.raises(ValidationError, match=message):
        AssuranceContext.model_validate(context)


def test_an_argument_of_another_provider_is_not_listed_as_left_out() -> None:
    context = _context(["ingress"], UNKNOWN)
    context["resource"]["tool_data"]["provider_source"] = "registry.terraform.io/another/aws"
    with pytest.raises(ValidationError, match="the contract does not list that argument"):
        AssuranceContext.model_validate(context)


def test_a_replaced_group_whose_code_gives_no_ingress_is_accepted() -> None:
    context = _context(["ingress"], UNKNOWN)
    context["resource"]["action"] = "replace"
    AssuranceContext.model_validate(context)
