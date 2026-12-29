"""One release's resource categories as a whole: the categories each provider has, what each tool's resource types are,
and what a resource's provider and cloud identifier say of its category."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.models.iac.tool_names import IacTool

__all__ = ["CategoryTable"]


def _sorted_lists(sets: Mapping[str, frozenset[str]]) -> dict[str, list[str]]:
    return {provider: sorted(names) for provider, names in sets.items()}


@dataclass(frozen=True)
class CategoryTable:
    """The resource categories one release of the contract shipped."""

    categories: Mapping[str, frozenset[str]]
    """Per provider, the categories a selector may name."""
    categories_of_types: Mapping[IacTool, Mapping[str, Mapping[str, str]]]
    """Per tool and provider, the category of each resource type that has one."""
    uncategorized_types: Mapping[IacTool, Mapping[str, frozenset[str]]]
    """Per tool and provider, the resource types that were reviewed and are in no category."""
    reviewed_provider_sources: Mapping[IacTool, Mapping[str, frozenset[str]]]
    """Per tool and provider, the source addresses of the provider whose resource types the table was reviewed
    against."""
    identified_categories: Mapping[str, frozenset[str]]
    """Per provider, the categories a cloud identifier can say a resource is of."""

    def category_of(self, tool: IacTool, provider: str, resource_type: str) -> str | None:
        """The category of ``resource_type`` of ``provider`` as ``tool`` declares it; None when the table has none,
        whether or not the type was reviewed (``is_uncategorized``)."""
        return self.categories_of_types.get(tool, {}).get(provider, {}).get(resource_type)

    def is_uncategorized(self, tool: IacTool, provider: str, resource_type: str) -> bool:
        """Whether ``resource_type`` of ``provider``, as ``tool`` declares it, was reviewed and is in no category."""
        return resource_type in self.uncategorized_types.get(tool, {}).get(provider, frozenset())

    def is_reviewed_source(self, tool: IacTool, provider: str, source: str) -> bool:
        """Whether the table was reviewed against the resource types of ``provider`` at the address ``source``."""
        return source in self.reviewed_provider_sources.get(tool, {}).get(provider, frozenset())

    def category_an_identifier_tells(self, provider: str, category: str | None) -> str | None:
        """``category`` when a cloud identifier of ``provider`` can say a resource is of it, else None: the identifier
        of a resource of any other category is told as no category, the same as one of a category the contract does not
        know."""
        return category if category in self.identified_categories.get(provider, frozenset()) else None

    def document(self) -> dict[str, Any]:
        """The table as the JSON object its digest is taken over."""
        return {
            "identified_categories": _sorted_lists(self.identified_categories),
            "categories": _sorted_lists(self.categories),
            "categories_of_types": {
                tool: {provider: dict(types) for provider, types in table.items()}
                for tool, table in self.categories_of_types.items()
            },
            "reviewed_provider_sources": {
                tool: _sorted_lists(sources) for tool, sources in self.reviewed_provider_sources.items()
            },
            "uncategorized_types": {tool: _sorted_lists(types) for tool, types in self.uncategorized_types.items()},
        }

    def digest(self) -> str:
        """The digest of ``document``."""
        return digest_of(self.document())
