"""The shape a Terraform state must have before it is read, and the refusals that name what is wrong with it."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.canonical.common.encoding import CanonicalizationError
from iltero_schemas.models.common.redaction import RedactionPolicyDocument
from iltero_schemas.redaction.common.apply import RedactionError
from iltero_schemas.redaction.common.policy import policy_from_document
from iltero_schemas.redaction.iac.state import redact_state
from iltero_schemas.redaction.iac.terraform import state_reading
from iltero_schemas.redaction.iac.terraform_state_shape import refuse_a_state_of_another_shape
from tests.conftest import VECTORS

RAW_STATES = VECTORS / "raw_states" / "iac"
CASES: list[dict[str, Any]] = json.loads(
    (VECTORS / "redaction" / "iac" / "state_cases.json").read_text(encoding="utf-8")
)["cases"]
REFUSED = [case for case in CASES if "refused" in case]


def _case(name: str) -> dict[str, Any]:
    return next(case for case in CASES if case["name"] == name)


def _state(case: dict[str, Any]) -> Any:
    if "state" in case:
        return case["state"]
    named = case["raw_state"]
    document = json.loads((RAW_STATES / named["file"]).read_text(encoding="utf-8"))
    return document if named["under"] is None else document[named["under"]]


def _policy(case: dict[str, Any]) -> Any:
    return policy_from_document(RedactionPolicyDocument.model_validate(case["policy"]))


def test_a_state_that_is_not_a_json_object_is_refused() -> None:
    with pytest.raises(RedactionError, match="a state is a JSON object"):
        refuse_a_state_of_another_shape([])


def test_a_state_with_no_values_and_no_version_is_not_refused() -> None:
    refuse_a_state_of_another_shape({"format_version": "1.0"})


@pytest.mark.parametrize("case", REFUSED, ids=lambda case: case["name"])
def test_a_state_of_another_shape_than_the_tool_writes_is_refused(case: dict[str, Any]) -> None:
    with pytest.raises((RedactionError, CanonicalizationError)) as refused:
        redact_state(case["tool"], _state(case), _policy(case))
    assert str(refused.value) == case["refused"]


def test_the_cases_cover_each_refusal_of_a_state() -> None:
    assert {case["refused"].split(" at ")[0].split(";")[0] for case in REFUSED} == {
        "a state is a JSON object",
        "a state holds no top-level key other than format_version, terraform_version, values and checks",
        "the values of a state are an object",
        "the values of a state hold no key other than root_module and outputs",
        "the outputs of a state are an object of outputs, each an object",
        "every output of a state says whether it is sensitive, true or false",
        "the module",
        "the resources of the module",
        "the sensitive values of the resource",
        "the child modules of the module",
        "every resource names its sensitive values, as the tool writes them",
        "an integer is outside the range JSON numbers hold exactly",
        "the state holds an object",
    }


def test_an_unknown_key_is_named_in_its_refusal() -> None:
    assert _case("terraform_state_with_an_unknown_top_level_key")["refused"].endswith("; it holds resource_changes")
    assert _case("terraform_state_with_an_unknown_key_under_values")["refused"].endswith("; they hold checks")


@pytest.mark.parametrize(
    ("name", "message"),
    [
        (
            "terraform_state_with_an_unknown_top_level_key_shaped_like_a_credential",
            "a state holds no top-level key other than format_version, terraform_version, values and checks",
        ),
        (
            "terraform_state_with_an_unknown_key_under_values_that_is_not_a_plain_identifier",
            "the values of a state hold no key other than root_module and outputs",
        ),
    ],
    ids=["shaped like a credential", "not a plain identifier"],
)
def test_an_unknown_key_a_rule_could_take_for_a_value_is_not_named(name: str, message: str) -> None:
    assert _case(name)["refused"] == message


def test_a_long_unknown_key_is_not_named() -> None:
    state = {"format_version": "1.0", "values": {"x" * 65: {}}}
    with pytest.raises(RedactionError) as refused:
        state_reading(state)
    assert str(refused.value) == "the values of a state hold no key other than root_module and outputs"
