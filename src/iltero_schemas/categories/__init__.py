"""Resource categories: the closed lists a selector names (see ``common.vocabulary``), and each IaC tool's table and
list of types in no category (see ``iac.tables``). ``common.shipped`` holds their digest."""

from iltero_schemas.categories.common.vocabulary import RESOURCE_CATEGORIES
from iltero_schemas.categories.iac.tables import (
    TOOL_CATEGORIES,
    UNCATEGORIZED,
    UNCATEGORIZED_TYPES,
    category_of,
)

__all__ = [
    "RESOURCE_CATEGORIES",
    "TOOL_CATEGORIES",
    "UNCATEGORIZED",
    "UNCATEGORIZED_TYPES",
    "category_of",
]
