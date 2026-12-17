"""The resource changes a plan lists: each resource object is named once, and a plan lists no more than the most one
comparison reads."""

from __future__ import annotations

import pytest

from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.models.iac.planned_resources import DUPLICATE_KEY, TOO_MANY, PlannedResource, check_resources_listed


def _resource(position: int, address: str, deposed_key: str | None = None) -> PlannedResource:
    return PlannedResource(position, address, deposed_key, ("create",), False, False)


def test_a_current_and_a_deposed_object_at_one_address_are_two_resource_objects() -> None:
    first, second = _resource(0, "terraform_data.a"), _resource(1, "terraform_data.a", "0a1b2c3d")
    assert first.key != second.key
    check_resources_listed([first, second])


def test_one_resource_object_listed_twice_is_refused() -> None:
    with pytest.raises(ValueError, match=DUPLICATE_KEY):
        check_resources_listed([_resource(0, "terraform_data.a"), _resource(1, "terraform_data.a")])


def test_more_resources_than_one_comparison_reads_are_refused() -> None:
    check_resources_listed([_resource(i, f"terraform_data.r{i}") for i in range(3)])
    many = [_resource(i, f"terraform_data.r{i}") for i in range(MAX_RESOURCES + 1)]
    with pytest.raises(ValueError, match=TOO_MANY):
        check_resources_listed(many)


def test_a_resources_compared_value_is_its_actions_its_import_and_its_move() -> None:
    assert PlannedResource(0, "a", None, ("delete", "create"), True, False).compared == (
        ("delete", "create"),
        True,
        False,
    )
