"""What a Terraform plan's configuration declares: its modules, and the resources of each with their addresses."""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from types import MappingProxyType
from typing import Any, NamedTuple

__all__ = [
    "ConfiguredModule",
    "as_mapping",
    "configured_address",
    "configured_modules",
    "configured_provisioners",
    "configured_resources",
]

# An index of an address: ``[0]``, or ``["key"]`` with its escapes.
_INDEX = re.compile(r'\[(?:"(?:[^"\\]|\\.)*"|[^\]]*)\]')


def configured_address(address: str) -> str:
    """``module.a["k"].aws_x.y[0]`` → ``module.a.aws_x.y``: the address as the configuration writes it.

    An index needs a closing bracket, so only the text up to the last one is searched: each opening bracket there has
    one after it, and the search takes time in proportion to the address's length.
    """
    end = address.rfind("]") + 1
    return _INDEX.sub("", address[:end]) + address[end:]


def as_mapping(value: Any) -> dict[str, Any]:
    """``value`` when it is an object, else an empty one: a section of the wrong shape is read as absent."""
    return value if isinstance(value, dict) else {}


class ConfiguredModule(NamedTuple):
    """A module of a plan's configuration: its address prefix (``""`` for the root, ``module.a.`` below it), the module,
    and the path where it starts in the plan."""

    prefix: str
    module: dict[str, Any]
    path: tuple[str | int, ...]


def configured_modules(configuration: Any) -> list[ConfiguredModule]:
    """Every module of a plan's ``configuration``, the root first among them. A section of the wrong shape is read as
    absent."""
    modules: list[ConfiguredModule] = []
    pending = [
        ConfiguredModule("", as_mapping(as_mapping(configuration).get("root_module")), ("configuration", "root_module"))
    ]
    while pending:
        found = pending.pop()
        modules.append(found)
        for name, call in as_mapping(found.module.get("module_calls")).items():
            pending.append(
                ConfiguredModule(
                    f"{found.prefix}module.{name}.",
                    as_mapping(as_mapping(call).get("module")),
                    (*found.path, "module_calls", name, "module"),
                )
            )
    return modules


def configured_resources(plan: Any) -> Iterator[tuple[str, dict[str, Any]]]:
    """Each resource the plan's configuration declares, with its configured address. A resource of a module the
    configuration leaves out is not given."""
    for prefix, module, _path in configured_modules(as_mapping(plan).get("configuration")):
        resources = module.get("resources")
        for resource in resources if isinstance(resources, list) else []:
            if isinstance(resource, dict) and isinstance(resource.get("address"), str):
                yield f"{prefix}{resource['address']}", resource


def configured_provisioners(plan: Any) -> Mapping[str, bool]:
    """Whether each resource of ``configured_resources`` has a provisioner, by its configured address."""
    listed = {address: resource.get("provisioners", []) for address, resource in configured_resources(plan)}
    return MappingProxyType({address: not isinstance(each, list) or bool(each) for address, each in listed.items()})
