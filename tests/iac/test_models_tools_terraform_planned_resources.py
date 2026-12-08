"""Terraform's reader of the resource changes its plan acts on, and what it refuses."""

from __future__ import annotations

from typing import Any

import pytest

from iltero_schemas.models.iac.planned_resources import DUPLICATE_KEY
from iltero_schemas.models.iac.tools.terraform_planned_resources import (
    DEPOSED_KEY_SHAPE,
    NO_TIMESTAMP,
    NOT_A_LIST,
    NOT_AN_OBJECT,
    NOT_TEXT,
    planned_resources,
)

# An action word that is not text.
NOT_TEXT_ACTION: Any = 1


def _change(address: str, actions: list[str], **fields: Any) -> dict[str, Any]:
    change = {"actions": actions, **fields.pop("change", {})}
    return {"address": address, "mode": "managed", "change": change, **fields}


def _plan(*changes: dict[str, Any]) -> dict[str, Any]:
    return {"timestamp": "2026-09-22T13:00:00Z", "resource_changes": list(changes)}


def test_the_reader_lists_managed_changes_that_act_and_keeps_imports_and_moves_that_do_nothing() -> None:
    plan = _plan(
        _change("terraform_data.a", ["create"]),
        _change("terraform_data.b", ["no-op"]),
        {**_change("data.terraform_data.c", ["read"]), "mode": "data"},
        _change("terraform_data.d", ["no-op"], change={"importing": {"id": "x"}}),
        _change("terraform_data.e", ["no-op"], previous_address="terraform_data.f"),
        _change("terraform_data.g", ["delete"], deposed="0a1b2c3d"),
    )
    read = planned_resources(plan)
    assert [(r.address, r.deposed_key, r.compared) for r in read.resources] == [
        ("terraform_data.a", None, (("create",), False, False)),
        ("terraform_data.d", None, (("no-op",), True, False)),
        ("terraform_data.e", None, (("no-op",), False, True)),
        ("terraform_data.g", "0a1b2c3d", (("delete",), False, False)),
    ]
    assert read.timestamp == "2026-09-22T13:00:00Z"


@pytest.mark.parametrize(
    ("plan", "message"),
    [
        ({"resource_changes": []}, NO_TIMESTAMP),
        ({"timestamp": "2026-09-22T13:00:00Z", "resource_changes": {}}, NOT_A_LIST),
        (_plan("terraform_data.a"), NOT_AN_OBJECT),  # type: ignore[arg-type]
        (_plan({"address": "terraform_data.a", "mode": "managed"}), NOT_AN_OBJECT),
        (_plan(_change("terraform_data.a", ["create", NOT_TEXT_ACTION])), NOT_TEXT),
        (_plan({**_change("terraform_data.a", ["create"]), "address": 3}), NOT_TEXT),
        (_plan(_change("terraform_data.a", ["create"], previous_address=7)), NOT_TEXT),
        (_plan(_change("terraform_data.a", ["delete"], deposed="0A1B2C3D")), DEPOSED_KEY_SHAPE),
        (_plan(_change("terraform_data.a", ["delete"], deposed="0a1b2c3d0")), DEPOSED_KEY_SHAPE),
        (_plan(_change("terraform_data.a", ["create"]), _change("terraform_data.a", ["update"])), DUPLICATE_KEY),
    ],
    ids=[
        "no timestamp",
        "changes not a list",
        "an entry that is text",
        "an entry with no change",
        "an action that is not text",
        "an address that is not text",
        "a previous address that is not text",
        "a deposed key in upper case",
        "a deposed key too long",
        "one key twice",
    ],
)
def test_the_reader_refuses_a_plan_of_another_shape(plan: Any, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        planned_resources(plan)


def test_a_current_and_a_deposed_object_at_one_address_are_two_keys() -> None:
    plan = _plan(_change("terraform_data.a", ["create"]), _change("terraform_data.a", ["delete"], deposed="0a1b2c3d"))
    assert len(planned_resources(plan).resources) == 2
