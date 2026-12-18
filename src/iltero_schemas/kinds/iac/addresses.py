"""What an IaC tool's resource address says of the resource's kind, for telling which resources an address could be.

A reading of the cloud names a resource by its cloud identity. Whether an address the tool could not resolve to a cloud
identity could be that resource depends on its kind, which the address's resource type gives (``kinds.iac.tables``).
Each tool's rule for reading the type out of its addresses is one entry below.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from types import MappingProxyType

from iltero_schemas.kinds.iac.tables import kind_of
from iltero_schemas.models.iac.tool_names import IacTool

__all__ = ["RESOURCE_TYPE_OF_ADDRESS", "TYPE_BELONGS_TO_PROVIDER", "type_could_be_of_kind"]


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
# Per tool: whether a resource type belongs to a cloud provider, for a type no table holds. Terraform names a type with
# its provider's name first (``aws_lambda_function``).
TYPE_BELONGS_TO_PROVIDER: Mapping[IacTool, Callable[[str, str], bool]] = MappingProxyType(
    {"terraform": lambda resource_type, provider: resource_type.partition("_")[0] == provider}
)


def type_could_be_of_kind(tool: IacTool, provider: str, resource_type: str | None, kind: str | None) -> bool:
    """Whether a resource of ``resource_type`` (read from its address by ``tool``; None when the address names none)
    could be of ``kind`` of ``provider``; ``kind`` None means the resource's kind is not one the contract knows. It is
    false only when the type is of a kind the tool's table holds, and another kind, or of another provider's type no
    table holds. An address that names no readable type could be anything."""
    if resource_type is None:
        return True
    own = kind_of(tool, provider, resource_type)
    if own is None:
        return TYPE_BELONGS_TO_PROVIDER[tool](resource_type, provider)
    return kind is None or own == kind
