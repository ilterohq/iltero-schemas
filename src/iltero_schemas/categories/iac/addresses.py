"""What an IaC tool's resource address says of the resource's category, for telling which resources an address could be.

A reading of the cloud names a resource by its cloud identity. Whether an address the tool could not resolve to a cloud
identity could be that resource depends on its category, which the address's resource type gives
(``categories.iac.tables``). Each tool's rule for reading the type out of its addresses is one entry below.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from types import MappingProxyType

from iltero_schemas.categories.common.table import CategoryTable
from iltero_schemas.models.iac.tool_names import IacTool

__all__ = [
    "FIRST_WORDS_OF_TERRAFORM_TYPES",
    "RESOURCE_TYPE_OF_ADDRESS",
    "TYPE_BELONGS_TO_PROVIDER",
    "type_could_be_of_category",
]


def _terraform_segments(address: str) -> list[str] | None:
    """The dot-separated names of a Terraform address with its instance keys removed (``["a.b"]``, ``[0]``), or None for
    an address with an unclosed key or a quote."""
    segments: list[str] = []
    current: list[str] = []
    depth = 0
    quoted = False
    escaped = False
    for character in address:
        if depth:
            if quoted:
                if escaped:
                    escaped = False
                elif character == "\\":
                    escaped = True
                elif character == '"':
                    quoted = False
            elif character == '"':
                quoted = True
            elif character == "[":
                depth += 1
            elif character == "]":
                depth -= 1
        elif character == "[":
            depth = 1
        elif character == ".":
            segments.append("".join(current))
            current = []
        else:
            current.append(character)
    if depth or quoted:
        return None
    segments.append("".join(current))
    return segments


def _terraform_resource_type(address: str) -> str | None:
    """The type of the managed resource a Terraform address names: its second to last name, once the module path
    (``module.name`` pairs) is left out; None for a data source or an address it cannot read."""
    segments = _terraform_segments(address)
    if segments is None:
        return None
    while len(segments) > 2 and segments[0] == "module":
        segments = segments[2:]
    return segments[0] if len(segments) == 2 and segments[0] not in ("data", "module") and segments[0] else None


# Per tool: the resource type of an address, or None when it names none a table could hold.
RESOURCE_TYPE_OF_ADDRESS: Mapping[IacTool, Callable[[str], str | None]] = MappingProxyType(
    {"terraform": _terraform_resource_type}
)
# For each cloud provider, the first word of the resource types of each Terraform provider that manages it. The word is
# what comes before the first underscore: ``aws`` in ``aws_lambda_function``. AWS has two such Terraform providers,
# ``aws`` and ``awscc``. A type with any other first word does not count as this cloud's, even when it creates a
# resource there. A record does not name the words it was written with, so adding or removing one can make a kept record
# fail its integrity check. Put a later change in the category table, whose digest each record names.
FIRST_WORDS_OF_TERRAFORM_TYPES: Mapping[str, frozenset[str]] = MappingProxyType({"aws": frozenset({"aws", "awscc"})})
# Per tool: whether a resource type belongs to a cloud provider, for a type no table holds.
TYPE_BELONGS_TO_PROVIDER: Mapping[IacTool, Callable[[str, str], bool]] = MappingProxyType(
    {
        "terraform": lambda resource_type, provider: (
            resource_type.partition("_")[0] in FIRST_WORDS_OF_TERRAFORM_TYPES[provider]
        )
    }
)


def type_could_be_of_category(
    categories: CategoryTable, tool: IacTool, provider: str, resource_type: str | None, category: str | None
) -> bool:
    """Whether a resource of ``resource_type`` (read from its address by ``tool``; None when the address names none)
    could be in ``category`` of ``provider``, by the table ``categories``; ``category`` None means the resource's
    category is not one the contract knows. It is false only when the type is in a category the tool's table holds, and
    another category; when the type was reviewed as in no category and ``category`` is given; or when it is another
    provider's type no table holds. An address that names no readable type could be anything."""
    if resource_type is None:
        return True
    own = categories.category_of(tool, provider, resource_type)
    if categories.is_uncategorized(tool, provider, resource_type):
        return category is None
    if own is None:
        return TYPE_BELONGS_TO_PROVIDER[tool](resource_type, provider)
    return category is None or own == category
