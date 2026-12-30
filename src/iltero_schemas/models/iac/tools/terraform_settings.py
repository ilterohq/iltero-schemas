"""How many settings a Terraform plan's reading pairs with a resource by inference."""

from __future__ import annotations

from typing import Any, Final

__all__ = ["settings_matched_by_inference"]

# What a related resource's ``via`` lists besides the names of arguments: how the two are tied, not a setting.
_NOT_AN_ARGUMENT: Final = frozenset({"count", "for_each", "depends_on", "provisioner", "module"})


def _list(value: Any) -> list[Any]:
    if not isinstance(value, list):
        raise TypeError("a reading of a plan lists its resources, their related resources and what ties them")
    return value


def settings_matched_by_inference(resources: Any) -> int:
    """How many entries of ``related``, over every one of ``resources`` (the resources of the reading of a plan),
    configure a resource through an argument and were paired with it by inference
    (``coverage_gaps.SETTINGS_MATCHED_BY_INFERENCE``). Each pair counts, whether or not a check read it. A value that
    is not shaped as a reading writes it raises ``TypeError``, ``KeyError`` or ``AttributeError``."""
    return sum(
        entry["relation"] == "configures"
        and entry["tool_data"]["match"] == "inferred_instance"
        and any(isinstance(place, str) and place not in _NOT_AN_ARGUMENT for place in _list(entry["via"]))
        for resource in _list(resources)
        for entry in ([] if resource["related"] is None else _list(resource["related"]))
    )
