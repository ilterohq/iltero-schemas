"""The resources a runtime check's resolution files give, indexed once so a reader finds the ones an assertion selects
without making a list for each assertion.

``ResolvedResources`` is built once from the resolutions, in the order of the files. It finds a resource by its cloud
identity, and groups the resources by tool, cloud provider and resource type, the three things an assertion's target
selects by (``unread_resources.selects_type``). A target selects whole groups, so the resources it selects are given
as group numbers, counted without being listed, and walked in the order of the files when a reader needs them
(``in_order``), one at a time.
"""

from __future__ import annotations

import heapq
from array import array
from typing import TYPE_CHECKING

from iltero_schemas.categories.iac.addresses import RESOURCE_TYPE_OF_ADDRESS
from iltero_schemas.models.iac.tool_names import IacTool
from iltero_schemas.models.iac.unread_resources import selects_type

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from iltero_schemas.models.common.assertion import Target
    from iltero_schemas.models.iac.runtime_resolutions import RuntimeResolution

__all__ = ["ResolvedResources", "ResourceGroupKey"]

ResourceGroupKey = tuple[IacTool, str, str | None]


class ResolvedResources:
    """The resolutions of a record's resolution files, each resource found by its place in the order of the files
    (counted from 0), which is also the order they are walked in."""

    def __init__(self, resolutions: Sequence[RuntimeResolution]) -> None:
        self._resolutions = resolutions
        self._place_of_cloud_identity: dict[tuple[str, str], int] = {}
        self._group_of_place = array("I")
        self._group_keys: list[ResourceGroupKey] = []
        self._places_of_group: list[list[int]] = []
        number_of_key: dict[ResourceGroupKey, int] = {}
        for place, each in enumerate(resolutions):
            self._place_of_cloud_identity[(each.identity.scheme, each.identity.value)] = place
            tool = each.resolution.tool
            key: ResourceGroupKey = (
                tool,
                each.identity.provider,
                RESOURCE_TYPE_OF_ADDRESS[tool](each.resolution.address),
            )
            group = number_of_key.get(key)
            if group is None:
                group = number_of_key[key] = len(self._group_keys)
                self._group_keys.append(key)
                self._places_of_group.append([])
            self._places_of_group[group].append(place)
            self._group_of_place.append(group)

    def __len__(self) -> int:
        return len(self._resolutions)

    def resolution_at(self, place: int) -> RuntimeResolution:
        """The resolution at ``place`` in the order of the files."""
        return self._resolutions[place]

    def place_of(self, scheme: str, value: str) -> int | None:
        """The place of the resource whose cloud identity is ``value`` in ``scheme``, or None when none is."""
        return self._place_of_cloud_identity.get((scheme, value))

    def group_at(self, place: int) -> int:
        """The number of the group the resource at ``place`` is in."""
        return self._group_of_place[place]

    def selected_groups(self, target: Target) -> list[int]:
        """The numbers of the groups whose resources ``target`` selects."""
        return [
            group
            for group, (tool, provider, resource_type) in enumerate(self._group_keys)
            if selects_type(target, tool, provider, resource_type)
        ]

    def count_selected(self, groups: Sequence[int]) -> int:
        """The number of resources in ``groups``."""
        return sum(len(self._places_of_group[group]) for group in groups)

    def in_order(self, groups: Sequence[int]) -> Iterator[int]:
        """The places of the resources in ``groups``, in the order of the files, one at a time and never as a list."""
        return heapq.merge(*(self._places_of_group[group] for group in groups))
