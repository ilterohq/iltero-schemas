"""What an exception about resources covers, and the failed result about a resource one covers."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.iac.resource_exceptions import (
    MAX_EXCEPTION_RESOURCES,
    ExceptedResourceFailure,
    ResourcesScope,
    named_by_its_address,
    resource_scope_key,
)
from tests.conftest import VECTORS

SCOPE: dict[str, Any] = json.loads((VECTORS / "served_exceptions" / "plan.json").read_text(encoding="utf-8"))["spec"][
    "exceptions"
][0]["scope"]
ADDRESS = Identity(scheme="terraform_address", value="aws_db_instance.payments", scope={"unit": "root"})


@pytest.mark.parametrize(
    ("identity", "named"),
    [
        (ADDRESS, True),
        (ADDRESS.model_copy(update={"scope": None}), False),
        (ADDRESS.model_copy(update={"scope": {"unit": "root", "region": "eu-west-1"}}), False),
        (Identity(scheme="aws_arn", value="a-cloud-identity", scope=None), False),
    ],
    ids=["address in its unit", "no unit", "more than its unit", "cloud identity"],
)
def test_an_exception_names_a_resource_by_its_address_scoped_by_its_unit(identity: Identity, named: bool) -> None:
    assert named_by_its_address(identity) is named


def test_a_scope_about_resources_names_each_by_its_address_and_at_most_its_limit() -> None:
    with pytest.raises(ValidationError, match="by its address, scoped by its unit and nothing else"):
        ResourcesScope.model_validate({**SCOPE, "resources": [{**SCOPE["resources"][0], "scope": None}]})
    many = [{**SCOPE["resources"][0], "value": f"aws_db_instance.r{n}"} for n in range(MAX_EXCEPTION_RESOURCES + 1)]
    with pytest.raises(ValidationError, match=f"at most {MAX_EXCEPTION_RESOURCES} items"):
        ResourcesScope.model_validate({**SCOPE, "resources": many})


def test_a_scope_about_resources_covers_each_resource_it_names_told_apart_by_its_kind() -> None:
    scope = ResourcesScope.model_validate(SCOPE)
    assert scope.keys == {resource_scope_key(Identity.model_validate(r)) for r in SCOPE["resources"]}
    assert {key[0] for key in scope.keys} == {"resources"}


def test_an_excepted_failure_about_a_resource_stands_in_order_by_assertion_kind_resource_and_engine() -> None:
    failure = ExceptedResourceFailure.model_validate(
        {
            "kind": "resources",
            "assertion": SCOPE["assertion"],
            "resource": ADDRESS,
            "engine": "opa",
            "exception_id": "e",
        }
    )
    assert failure.order == (
        SCOPE["assertion"]["id"],
        "resources",
        ("terraform_address", ADDRESS.value, (("unit", "root"),)),
        "opa",
    )
    assert failure.exception_ids == {"e"}
