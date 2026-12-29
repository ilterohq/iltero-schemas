"""The address range operator and the comparisons over a list holding a hidden value, on the pinned evaluator."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any

import pytest

from iltero_schemas.assertions.paths import SHIPPED_DOCUMENTS
from iltero_schemas.ast import parse, parse_document
from iltero_schemas.ast.nodes import Operator
from iltero_schemas.compiler import compile
from tests.conftest import evaluate_with_opa

OPERATOR = Operator.INCLUDES_ADDRESS_RANGE_AT_LEAST_AS_WIDE_AS.value
THING = {
    "kind": "resource",
    "resources": [{"tool": "terraform", "provider": "aws", "resource_types": ["aws_db_instance"]}],
}
REDACTED = {"__redacted": True}
AFTER_DEPLOY = {"__unknown": True, "reason": "known_after_deploy"}
OTHER_UNKNOWN = {"__unknown": True, "reason": "something_else"}


def _document(assert_: Any) -> dict[str, Any]:
    return {
        "apiVersion": "iltero.com/v1",
        "kind": "TechnicalAssertion",
        "metadata": {"id": "ACME.IAC.RESOURCE.AWS.TEST.RANGES", "version": "1.0.0", "title": "t"},
        "spec": {"change_type": "iac_change", "stage": "plan", "target": THING, "assert": assert_},
    }


def _evaluate(
    opa: Path, capabilities: Path, tmp_path: Path, assert_: Any, after: dict[str, Any], **parts: Any
) -> dict[str, Any]:
    module = compile(parse_document(_document(assert_)))
    path = tmp_path / "module.rego"
    path.write_bytes(module.source)
    context = {
        "subject": {"kind": "resource", "key": "sha256:" + "0" * 64},
        "organization_scope": {"environment": {"name": "production", "production": True}},
        "resource": {"id": "x", "type": "aws_db_instance", "after": after},
        **parts,
    }
    result: dict[str, Any] = evaluate_with_opa(opa, capabilities, path, module.package, context)
    return result


def _is_wide(text: str, ipv4_limit: int, ipv6_limit: int) -> bool:
    """What the operator must answer for a range ``text``, worked out with Python's own address library."""
    network = ipaddress.ip_network(text, strict=False)
    inside_ipv6 = ipaddress.IPv6Network("::ffff:0:0/96")
    if isinstance(network, ipaddress.IPv6Network) and network.prefixlen >= 96 and network.subnet_of(inside_ipv6):
        return network.prefixlen - 96 <= ipv4_limit
    return network.prefixlen <= (ipv4_limit if isinstance(network, ipaddress.IPv4Network) else ipv6_limit)


RANGES = [
    "0.0.0.0/0",
    "0.0.0.0/1",
    "128.0.0.0/1",
    "0.0.0.0/6",
    "0.0.0.0/7",
    "0.0.0.0/8",
    "10.0.0.0/8",
    "10.0.0.0/7",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "240.0.0.0/4",
    "224.0.0.0/3",
    "1.2.3.4/32",
    "8.8.8.8/0",
    "100.64.0.0/10",
    "::/0",
    "0::/0",
    "::0/0",
    "0:0:0:0:0:0:0:0/0",
    "::/1",
    "8000::/1",
    "::/5",
    "::/6",
    "::/7",
    "::/8",
    "::/64",
    "2000::/3",
    "2600::/7",
    "2600::/8",
    "2001:db8::/32",
    "fc00::/7",
    "fd00::/8",
    "fe80::/10",
    "ff00::/8",
    "::ffff:0:0/96",
    "::ffff:0.0.0.0/96",
    "::ffff:0:0/103",
    "::ffff:0:0/104",
    "::ffff:10.0.0.0/104",
    "::ffff:10.0.0.0/120",
    "::ffff:0:0/97",
    "::/80",
    "::/96",
    "::/95",
    "64:ff9b::/96",
    "2002::/16",
    "::1/128",
    "0:0:0:0:0:ffff:0:0/96",
    "0000:0000:0000:0000:0000:0000:0000:0000/0",
]
NOT_RANGES = [
    "",
    "garbage",
    "*",
    "1.2.3.4",
    "1.2.3.4/33",
    "::/129",
    "10.0.0.0/-1",
    "010.0.0.0/8",
    " 10.0.0.0/8",
    "10.0.0.0/8 ",
    "10.0.0.0/8\n",
    "fe80::1%eth0/64",
    "10.0.0.0/8/8",
    "1.2.3/24",
    "0x0a.0.0.0/8",
    "::g/8",
    "1.2.3.4/255.0.0.0",
    5,
    1.5,
    True,
    {"a": 1},
    [[]],
]
LIMITS = [(7, 6), (0, 0), (8, 8), (32, 64), (1, 3)]


@pytest.mark.parametrize(("ipv4_limit", "ipv6_limit"), LIMITS)
def test_the_operator_agrees_with_python_over_a_fixed_set_of_ranges(
    opa: Path, capabilities: Path, tmp_path: Path, ipv4_limit: int, ipv6_limit: int
) -> None:
    check = {"path": "resource.after.range", OPERATOR: [f"0.0.0.0/{ipv4_limit}", f"::/{ipv6_limit}"]}
    for text in RANGES:
        result = _evaluate(opa, capabilities, tmp_path, check, {"range": text})
        assert result["status"] == ("pass" if _is_wide(text, ipv4_limit, ipv6_limit) else "fail"), text


def test_a_list_is_wide_when_one_of_its_ranges_is(opa: Path, capabilities: Path, tmp_path: Path) -> None:
    check = {"path": "resource.after.range", OPERATOR: ["0.0.0.0/7", "::/6"]}
    for listed, wide in (
        (["10.0.0.0/8", "0.0.0.0/0"], True),
        (["0.0.0.0/0", "garbage"], True),
        (["0.0.0.0/0", REDACTED], True),
        (["10.0.0.0/8", "fc00::/7"], False),
        ([], False),
        (None, False),
    ):
        result = _evaluate(opa, capabilities, tmp_path, check, {"range": listed})
        assert result["status"] == ("pass" if wide else "fail"), listed


def test_a_value_that_is_not_an_address_range_is_unknown_for_its_own_reason(
    opa: Path, capabilities: Path, tmp_path: Path
) -> None:
    check = {"path": "resource.after.range", OPERATOR: ["0.0.0.0/7", "::/6"]}
    for text in NOT_RANGES:
        for held in (text, ["10.0.0.0/8", text]):
            result = _evaluate(opa, capabilities, tmp_path, check, {"range": held})
            assert (result["status"], result["reason"]) == ("unknown", "resource.after.range: not_an_address_range"), (
                held
            )
    result = _evaluate(opa, capabilities, tmp_path, check, {"range": ["10.0.0.0/8", None]})
    assert result["observations"]["unknown"] == {"path": "resource.after.range", "reason": "not_an_address_range"}


def test_a_group_holding_every_malformed_value_returns_its_result_in_strict_mode(
    opa: Path, capabilities: Path, tmp_path: Path
) -> None:
    check = {"path": "resource.after.range", OPERATOR: ["0.0.0.0/7", "::/6"]}
    result = _evaluate(opa, capabilities, tmp_path, check, {"range": NOT_RANGES})
    assert (result["status"], result["reason"]) == ("unknown", "resource.after.range: not_an_address_range")


@pytest.mark.parametrize(
    ("held", "reason"),
    [
        (["10.0.0.0/8", REDACTED], "redacted"),
        (["10.0.0.0/8", AFTER_DEPLOY], "known_after_deploy"),
        (["10.0.0.0/8", OTHER_UNKNOWN], "something_else"),
        ([AFTER_DEPLOY, REDACTED], "redacted"),
        ([AFTER_DEPLOY, OTHER_UNKNOWN], "something_else"),
        (["bad", REDACTED, AFTER_DEPLOY], "not_an_address_range"),
        ([OTHER_UNKNOWN, REDACTED], "redacted"),
    ],
)
def test_a_hidden_element_of_a_list_with_no_wide_range_is_named_by_the_order_of_reasons(
    opa: Path, capabilities: Path, tmp_path: Path, held: list[Any], reason: str
) -> None:
    check = {"path": "resource.after.range", OPERATOR: ["0.0.0.0/7", "::/6"]}
    result = _evaluate(opa, capabilities, tmp_path, check, {"range": held})
    assert (result["status"], result["reason"]) == ("unknown", f"resource.after.range: {reason}")


def test_a_list_unknown_as_a_whole_or_missing_keeps_its_own_reason(
    opa: Path, capabilities: Path, tmp_path: Path
) -> None:
    check = {"path": "resource.after.range", OPERATOR: ["0.0.0.0/7", "::/6"]}
    for after, reason in (
        ({"range": AFTER_DEPLOY}, "known_after_deploy"),
        ({"range": REDACTED}, "redacted"),
        ({}, "path_missing"),
    ):
        result = _evaluate(opa, capabilities, tmp_path, check, after)
        assert result["reason"] == f"resource.after.range: {reason}"


@pytest.mark.parametrize(
    ("first", "second", "named"),
    [
        (AFTER_DEPLOY, REDACTED, "b"),
        (REDACTED, AFTER_DEPLOY, "a"),
        (OTHER_UNKNOWN, AFTER_DEPLOY, "a"),
        (AFTER_DEPLOY, OTHER_UNKNOWN, "b"),
        (REDACTED, OTHER_UNKNOWN, "a"),
        (AFTER_DEPLOY, AFTER_DEPLOY, "a"),
    ],
)
def test_two_conditions_of_one_check_name_the_value_that_is_not_known_after_the_deployment_first(
    opa: Path, capabilities: Path, tmp_path: Path, first: Any, second: Any, named: str
) -> None:
    check = {"all": [{"path": "resource.after.a", "equal": 1}, {"path": "resource.after.b", "equal": 1}]}
    result = _evaluate(opa, capabilities, tmp_path, check, {"a": first, "b": second})
    assert result["reason"].startswith(f"resource.after.{named}:")


def test_the_two_operands_of_one_comparison_name_the_value_that_is_not_known_after_the_deployment_first(
    opa: Path, capabilities: Path, tmp_path: Path
) -> None:
    check = {"path": "resource.after.a", "equal": {"path": "resource.after.b"}}
    result = _evaluate(opa, capabilities, tmp_path, check, {"a": AFTER_DEPLOY, "b": REDACTED})
    assert result["reason"] == "resource.after.b: redacted"


_LISTS = {
    "contains": {"path": "resource.after.list", "contains": "owner"},
    "in": {"path": "resource.after.kind", "in": {"path": "resource.after.list"}},
    "not_in": {"path": "resource.after.kind", "not_in": {"path": "resource.after.list"}},
    "equal": {"path": "resource.after.list", "equal": {"path": "resource.after.other"}},
    "not_equal": {"path": "resource.after.list", "not_equal": {"path": "resource.after.other"}},
}


@pytest.mark.parametrize(
    ("operator", "after", "status", "reason"),
    [
        ("contains", {"list": ["owner", REDACTED]}, "pass", "assert: true"),
        ("contains", {"list": ["x", REDACTED]}, "unknown", "resource.after.list: redacted"),
        ("contains", {"list": ["x", AFTER_DEPLOY]}, "unknown", "resource.after.list: known_after_deploy"),
        ("contains", {"list": ["x"]}, "fail", None),
        ("in", {"kind": "a", "list": ["a", REDACTED]}, "pass", "assert: true"),
        ("in", {"kind": "a", "list": ["b", REDACTED]}, "unknown", "resource.after.list: redacted"),
        ("in", {"kind": "a", "list": ["b"]}, "fail", None),
        ("not_in", {"kind": "a", "list": ["a", REDACTED]}, "fail", None),
        ("not_in", {"kind": "a", "list": ["b", REDACTED]}, "unknown", "resource.after.list: redacted"),
        ("not_in", {"kind": "a", "list": ["b"]}, "pass", "assert: true"),
        ("equal", {"list": ["a", REDACTED], "other": ["a", REDACTED]}, "unknown", "resource.after.list: redacted"),
        ("equal", {"list": ["a"], "other": ["a", AFTER_DEPLOY]}, "unknown", "resource.after.other: known_after_deploy"),
        ("equal", {"list": ["a"], "other": ["a"]}, "pass", "assert: true"),
        ("equal", {"list": ["a", REDACTED], "other": None}, "fail", None),
        ("not_equal", {"list": {"k": REDACTED}, "other": {"k": 1}}, "unknown", "resource.after.list: redacted"),
        ("not_equal", {"list": {"k": 1}, "other": {"k": 2}}, "pass", "assert: true"),
    ],
)
def test_a_comparison_over_a_list_or_object_holding_a_hidden_value_is_unknown_unless_what_is_known_decides(
    opa: Path, capabilities: Path, tmp_path: Path, operator: str, after: dict[str, Any], status: str, reason: str | None
) -> None:
    result = _evaluate(opa, capabilities, tmp_path, _LISTS[operator], after)
    assert result["status"] == status
    if reason is not None:
        assert result["reason"] == reason


HIDDEN_FIELD = {"a": REDACTED}


@pytest.mark.parametrize(
    ("operator", "after", "status", "reason"),
    [
        ("not_in", {"kind": HIDDEN_FIELD, "list": [{"a": 1}]}, "unknown", "resource.after.kind: redacted"),
        ("not_in", {"kind": {"a": 1}, "list": [HIDDEN_FIELD]}, "unknown", "resource.after.list: redacted"),
        ("in", {"kind": HIDDEN_FIELD, "list": [HIDDEN_FIELD]}, "unknown", "resource.after.kind: redacted"),
        ("in", {"kind": {"a": 1}, "list": [HIDDEN_FIELD]}, "unknown", "resource.after.list: redacted"),
        ("in", {"kind": [1, [REDACTED]], "list": [[1, [2]]]}, "unknown", "resource.after.kind: redacted"),
        ("in", {"kind": {"a": 1}, "list": [{"a": 1}, HIDDEN_FIELD]}, "pass", "assert: true"),
        ("not_in", {"kind": {"a": 1}, "list": [{"a": 1}, HIDDEN_FIELD]}, "fail", None),
        ("not_in", {"kind": {"a": 1}, "list": [{"a": 2}]}, "pass", "assert: true"),
        ("not_in", {"kind": "a", "list": [HIDDEN_FIELD]}, "pass", "assert: true"),
        ("contains_reference", {"list": [{"a": 1}], "kind": HIDDEN_FIELD}, "unknown", "resource.after.kind: redacted"),
        ("contains_reference", {"list": [HIDDEN_FIELD], "kind": {"a": 1}}, "unknown", "resource.after.list: redacted"),
        ("contains_reference", {"list": "text", "kind": HIDDEN_FIELD}, "fail", None),
        ("contains", {"list": [HIDDEN_FIELD]}, "fail", None),
    ],
)
def test_a_hidden_value_inside_a_list_or_object_looked_for_is_never_compared(
    opa: Path, capabilities: Path, tmp_path: Path, operator: str, after: dict[str, Any], status: str, reason: str | None
) -> None:
    checks = {
        **_LISTS,
        "contains_reference": {"path": "resource.after.list", "contains": {"path": "resource.after.kind"}},
    }
    result = _evaluate(opa, capabilities, tmp_path, checks[operator], after)
    assert result["status"] == status
    if reason is not None:
        assert result["reason"] == reason


@pytest.mark.parametrize(
    ("operator", "after", "reason"),
    [
        ("in", {"kind": AFTER_DEPLOY, "list": "text"}, "resource.after.list: not_a_list"),
        ("in", {"kind": AFTER_DEPLOY, "list": ["b", REDACTED]}, "resource.after.list: redacted"),
        ("not_in", {"kind": HIDDEN_FIELD, "list": AFTER_DEPLOY}, "resource.after.kind: redacted"),
        ("equal", {"list": AFTER_DEPLOY, "other": ["a", REDACTED]}, "resource.after.other: redacted"),
        ("not_equal", {"list": ["a", REDACTED], "other": AFTER_DEPLOY}, "resource.after.list: redacted"),
        ("in", {"kind": AFTER_DEPLOY, "list": ["b"]}, "resource.after.kind: known_after_deploy"),
        ("equal", {"list": AFTER_DEPLOY, "other": ["a"]}, "resource.after.list: known_after_deploy"),
    ],
)
def test_a_value_known_after_the_deployment_is_named_only_when_the_other_side_can_be_read(
    opa: Path, capabilities: Path, tmp_path: Path, operator: str, after: dict[str, Any], reason: str
) -> None:
    result = _evaluate(opa, capabilities, tmp_path, _LISTS[operator], after)
    assert (result["status"], result["reason"]) == ("unknown", reason)


def test_a_long_list_of_hidden_values_is_answered_in_time_that_grows_with_its_length(
    opa: Path, capabilities: Path, tmp_path: Path
) -> None:
    """Comparing every element with every other would take minutes, past the time the evaluator is given."""
    hidden = [AFTER_DEPLOY] * 20_000 + [REDACTED]
    result = _evaluate(opa, capabilities, tmp_path, _LISTS["contains"], {"list": hidden})
    assert result["reason"] == "resource.after.list: redacted"


NONE_LEFT_OUT: dict[str, list[str]] = {"arguments_left_out": []}
_SSH = "ILT.IAC.RESOURCE.AWS.EC2.NO_OPEN_SSH_OR_RDP"


@pytest.mark.parametrize(
    ("protocol", "from_port", "to_port", "status"),
    [
        ("tcp", 22, None, "fail"),
        ("Tcp", None, 22, "fail"),
        ("UDP", None, None, "fail"),
        ("6", 1, None, "fail"),
        ("17", None, 1, "fail"),
        ("icmpv6", None, None, "pass"),
        ("50", None, None, "pass"),
        ("aLL", None, None, "fail"),
        ("-1", None, None, "fail"),
        ("tcp", 20, 30, "fail"),
        ("tcp", 443, 443, "pass"),
    ],
)
@pytest.mark.parametrize("resource_type", ["group", "rule", "ingress_rule"])
def test_a_wide_range_with_no_ports_fails_only_for_a_protocol_that_has_ports(
    opa: Path,
    capabilities: Path,
    tmp_path: Path,
    resource_type: str,
    protocol: str,
    from_port: int | None,
    to_port: int | None,
    status: str,
) -> None:
    ports = {"from_port": from_port, "to_port": to_port}
    ranges = {"cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": None}
    resources: dict[str, tuple[str, dict[str, Any]]] = {
        "group": ("aws_security_group", {"ingress": [{**ports, **ranges, "protocol": protocol}]}),
        "rule": ("aws_security_group_rule", {**ports, **ranges, "protocol": protocol, "type": "ingress"}),
        "ingress_rule": (
            "aws_vpc_security_group_ingress_rule",
            {**ports, "ip_protocol": protocol, "cidr_ipv4": "0.0.0.0/0", "cidr_ipv6": None},
        ),
    }
    type_name, after = resources[resource_type]
    module = compile(parse(SHIPPED_DOCUMENTS[_SSH].read_text(encoding="utf-8")))
    path = tmp_path / "module.rego"
    path.write_bytes(module.source)
    context = {
        "subject": {"kind": "resource", "key": "sha256:" + "0" * 64},
        "organization_scope": {"environment": {"name": "production", "production": True}},
        "resource": {"id": "x", "type": type_name, "provider": "aws", "after": after, "tool_data": NONE_LEFT_OUT},
    }
    result = evaluate_with_opa(opa, capabilities, path, module.package, context)
    assert result["status"] == status, result
