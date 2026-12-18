"""Reading a value from parsed JSON through nested objects."""

from __future__ import annotations

from iltero_schemas.models.common.nested_value import value_at


def test_a_value_is_found_only_through_objects() -> None:
    listed = [{"id": "x"}]
    assert value_at({"a": {"b": listed}}, ("a", "b")) == listed
    assert value_at({"a": []}, ("a", "b")) is None
    assert value_at({}, ("a", "b")) is None
    assert value_at([], ()) == []
