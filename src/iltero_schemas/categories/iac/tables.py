"""Each IaC tool's table of categories: which category each of its resource types is, per provider.

The table is data, one JSON file per tool beside this module, so every
consumer names a resource's category the same way and a reader can check the category
an evaluation input claims. A type is in one of three places:

- the table gives it a category;
- the tool's list of types in no category (``<tool>_uncategorized.json``) names it, with the reason,
  the day it was reviewed and the provider version it was reviewed against: no argument of the type, its tags aside,
  can give access, open a network path, delete stored data, weaken monitoring or encryption, or run code. A policy can
  allow access by tag; that is not looked at here. An evaluation input gives its category as ``UNCATEGORIZED``;
- neither names it, since nobody has reviewed it. The input then carries the unknown marker in place of a category.
"""

from __future__ import annotations

from collections.abc import Mapping
from importlib import resources
from types import MappingProxyType
from typing import Any, Final

from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.models.iac.tool_names import IacTool

__all__ = [
    "REVIEWED_PROVIDER_SOURCES",
    "TOOL_CATEGORIES",
    "UNCATEGORIZED",
    "UNCATEGORIZED_TYPES",
    "category_of",
]

# What an evaluation input gives as the category of a resource whose type was reviewed and is in no category. No
# provider lists it as a category, so no selector can name it.
UNCATEGORIZED: Final = "uncategorized"

_TOOLS: tuple[IacTool, ...] = ("terraform",)


def _read(name: str) -> Any:
    return strict_json((resources.files(__package__) / name).read_bytes(), name)


def _load(tool: IacTool) -> Mapping[str, Mapping[str, str]]:
    table = _read(f"{tool}.json")
    return MappingProxyType({provider: MappingProxyType(types) for provider, types in table.items()})


def _load_uncategorized(tool: IacTool) -> Mapping[str, frozenset[str]]:
    reviewed = _read(f"{tool}_uncategorized.json")
    return MappingProxyType({provider: frozenset(types) for provider, types in reviewed.items()})


TOOL_CATEGORIES: Mapping[IacTool, Mapping[str, Mapping[str, str]]] = MappingProxyType(
    {tool: _load(tool) for tool in _TOOLS}
)
# Per tool and provider, the resource types that were reviewed and are in no category.
UNCATEGORIZED_TYPES: Mapping[IacTool, Mapping[str, frozenset[str]]] = MappingProxyType(
    {tool: _load_uncategorized(tool) for tool in _TOOLS}
)
# Per tool, for each provider with a list of resource categories, the sources whose resource types the category table
# was reviewed against. A provider of the same short name at any other source, such as a fork, is still checked by the
# table, and its resources are counted as a gap, since the table may not describe it.
REVIEWED_PROVIDER_SOURCES: Mapping[IacTool, Mapping[str, frozenset[str]]] = MappingProxyType(
    {
        "terraform": MappingProxyType(
            {"aws": frozenset({"registry.terraform.io/hashicorp/aws", "registry.opentofu.org/hashicorp/aws"})}
        )
    }
)


def category_of(tool: IacTool, provider: str, resource_type: str) -> str | None:
    """The category of ``resource_type`` of ``provider`` as ``tool`` declares it; None when the table has none, whether
    or not the type was reviewed (``UNCATEGORIZED_TYPES``)."""
    return TOOL_CATEGORIES[tool].get(provider, {}).get(resource_type)
