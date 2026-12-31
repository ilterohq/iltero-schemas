"""The resource categories this release of the contract ships, the ones earlier releases shipped, and the digest of
each.

A digest is of a whole table (``CategoryTable``): the categories a selector may name for each provider, each tool's
table of categories and list of types in no category, the provider sources they were reviewed against, and the
categories a cloud identifier can tell. It changes whenever one of these does; the reasons given for a type in no
category are not part of it. An evaluation input and a record name the digest of the categories they were written with,
and a reader compares them with exactly those categories (``categories_of_digest``), because a later release may give a
type another category and a document written before that is still true.

``EARLIER_CATEGORIES.json`` holds the whole table of each earlier release. It is empty until the first release. From the
first release it is append-only: a release adds the table it replaces and never removes one. A document that names a
digest neither this release nor an earlier one shipped is refused. A program that takes in a new record accepts only
the digest it expects, ``RESOURCE_CATEGORIES_DIGEST``.

A resource identities document names no digest, so it is always compared with this release's categories: a type of a
category a cloud identifier can tell never changes its category.
"""

from __future__ import annotations

from collections.abc import Mapping
from importlib import resources
from types import MappingProxyType
from typing import Annotated, Any

from pydantic import AfterValidator

from iltero_schemas.categories.common.table import CategoryTable
from iltero_schemas.categories.common.vocabulary import RESOURCE_CATEGORIES
from iltero_schemas.categories.iac.tables import REVIEWED_PROVIDER_SOURCES, TOOL_CATEGORIES, UNCATEGORIZED_TYPES
from iltero_schemas.models.common.fields import Digest
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.models.providers.registry import CLOUD_PROVIDERS

__all__ = [
    "EARLIER_CATEGORY_TABLES",
    "RESOURCE_CATEGORIES_DIGEST",
    "ResourceCategoriesDigest",
    "SHIPPED_CATEGORY_TABLE",
    "categories_of_digest",
    "parse_earlier_category_tables",
]

_FILE = "EARLIER_CATEGORIES.json"
_PARTS = {
    "identified_categories",
    "categories",
    "categories_of_types",
    "reviewed_provider_sources",
    "uncategorized_types",
}

SHIPPED_CATEGORY_TABLE = CategoryTable(
    categories=RESOURCE_CATEGORIES,
    categories_of_types=TOOL_CATEGORIES,
    uncategorized_types=UNCATEGORIZED_TYPES,
    reviewed_provider_sources=REVIEWED_PROVIDER_SOURCES,
    identified_categories=MappingProxyType(
        {name: provider.identified_categories for name, provider in CLOUD_PROVIDERS.items()}
    ),
)
RESOURCE_CATEGORIES_DIGEST: str = SHIPPED_CATEGORY_TABLE.digest()


def _sets(lists: Mapping[str, list[str]]) -> dict[str, frozenset[str]]:
    return {provider: frozenset(names) for provider, names in lists.items()}


def _table(document: Mapping[str, Any]) -> CategoryTable:
    return CategoryTable(
        categories=_sets(document["categories"]),
        categories_of_types=document["categories_of_types"],
        uncategorized_types={tool: _sets(types) for tool, types in document["uncategorized_types"].items()},
        reviewed_provider_sources={
            tool: _sets(sources) for tool, sources in document["reviewed_provider_sources"].items()
        },
        identified_categories=_sets(document["identified_categories"]),
    )


def parse_earlier_category_tables(raw: Any, shipped_digest: str) -> Mapping[str, CategoryTable]:
    """The tables in ``raw``, the parsed file, each under its digest. Raises ``ValueError`` when ``raw`` is not a list
    of objects with the parts of a table, holds one twice, or holds the one of ``shipped_digest``, which this package
    ships."""
    if not isinstance(raw, list) or not all(isinstance(each, dict) and set(each) == _PARTS for each in raw):
        raise ValueError(f"{_FILE} is a list of the whole tables of resource categories earlier releases shipped")
    tables = {table.digest(): table for table in map(_table, raw)}
    if len(tables) != len(raw):
        raise ValueError(f"{_FILE} holds each table of resource categories once")
    if shipped_digest in tables:
        raise ValueError(f"{_FILE} does not hold the table of resource categories this package ships")
    return MappingProxyType(tables)


EARLIER_CATEGORY_TABLES: Mapping[str, CategoryTable] = parse_earlier_category_tables(
    strict_json((resources.files(__package__) / _FILE).read_bytes(), _FILE), RESOURCE_CATEGORIES_DIGEST
)


def categories_of_digest(digest: str) -> CategoryTable:
    """The resource categories whose digest is ``digest``, which this release or an earlier one shipped. Raises
    ``ValueError`` for any other."""
    if digest == RESOURCE_CATEGORIES_DIGEST:
        return SHIPPED_CATEGORY_TABLE
    if digest not in EARLIER_CATEGORY_TABLES:
        raise ValueError(
            "the resource categories a document was written with are ones this release of the contract or an earlier "
            "one shipped"
        )
    return EARLIER_CATEGORY_TABLES[digest]


def _shipped_by_a_release(digest: str) -> str:
    categories_of_digest(digest)
    return digest


# The digest of the resource categories a document was written with: the ones this release ships, or an earlier one did.
ResourceCategoriesDigest = Annotated[Digest, AfterValidator(_shipped_by_a_release)]
