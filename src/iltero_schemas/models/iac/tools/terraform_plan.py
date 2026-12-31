"""What the contract reads from a Terraform plan (``terraform show -json``): its resource addresses, the resources
that configure another, the values it knows only after the deployment, and the resources a stage's scanner verdicts are
about.

A resource configures another when an argument of its configuration refers to
that other resource (``bucket = aws_s3_bucket.logs.id``), within the same
module, as the plan's own configuration says, never guessed by name. A scanner
check that reports on the configuring resource (an S3 bucket's public access
block) is then about the resource it configures. Each instance of the
configuring resource configures every instance of the referred one in the same
module instance, so a result about one instance is also read for the other
instances of the resource it refers to.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping
from types import MappingProxyType
from typing import Any

__all__ = [
    "plan_configures",
    "plan_resource_addresses",
    "plan_scope_entries",
    "plan_unknown_paths",
    "split_address",
]

# One step of a Terraform address: a name, then an optional instance key ``[0]`` or ``["a.b"]``.
_STEP = re.compile(r'([A-Za-z0-9_-]+)(\[(?:[0-9]+|"(?:[^"\\]|\\.)*")\])?')


def _steps(address: str) -> list[tuple[str, str]]:
    """The steps of ``address`` as (name, instance key) pairs; ``ValueError`` for text that is not an address."""
    steps, position = [], 0
    while True:
        match = _STEP.match(address, position)
        if match is None:
            raise ValueError("is not a Terraform resource address")
        steps.append((match.group(1), match.group(2) or ""))
        position = match.end()
        if position == len(address):
            return steps
        if address[position] != ".":
            raise ValueError("is not a Terraform resource address")
        position += 1


def split_address(plan_address: str) -> tuple[list[tuple[str, str]], tuple[str, str]]:
    """A managed resource address as its module path, as (``module``, name with instance key) steps, and its type and
    name; ``ValueError`` for text that is not one."""
    steps = _steps(plan_address)
    if len(steps) < 2 or len(steps) % 2:
        raise ValueError("is not a Terraform managed resource address")
    module, resource = steps[:-2], steps[-2:]
    # A module path is ``module.NAME`` steps, each name with its instance key if any; the resource is ``TYPE.NAME``.
    module_steps_valid = all(
        (name == "module") == (number % 2 == 0) and not (key and number % 2 == 0)
        for number, (name, key) in enumerate(module)
    )
    if resource[0][0] == "module" or resource[0][1] or not module_steps_valid:
        raise ValueError("is not a Terraform managed resource address")
    return module, (resource[0][0], resource[1][0])


def plan_resource_addresses(plan: object) -> list[str]:
    """Every managed resource instance a Terraform plan (``terraform show -json``) lists, whatever its action,
    sorted."""
    changes = plan.get("resource_changes") if isinstance(plan, dict) else None
    if not isinstance(changes, list):
        raise ValueError("is not a Terraform plan with a list of resource changes")
    addresses = {
        change["address"]
        for change in changes
        if isinstance(change, dict) and change.get("mode") == "managed" and isinstance(change.get("address"), str)
    }
    return sorted(addresses)


def _references(node: Any) -> Iterator[str]:
    """Every reference an argument's expression, or a nested block of them, names. What a fixed value
    (``constant_value``) holds is not looked at."""
    if isinstance(node, dict):
        refs = node.get("references")
        if isinstance(refs, list):
            yield from (ref for ref in refs if isinstance(ref, str))
        for key, value in node.items():
            # A fixed value is a value, never an expression: a map written with a key ``references`` names nothing.
            if key != "constant_value" and isinstance(value, dict | list):
                yield from _references(value)
    elif isinstance(node, list):
        for value in node:
            yield from _references(value)


def _configured(module: Any, path: str) -> Iterator[tuple[str, str]]:
    """(configuring resource, referred resource) pairs of ``module``'s configuration and its calls, by their
    addresses in the configuration (``module.notify.aws_sns_topic.alerts``), without instance keys."""
    if not isinstance(module, dict):
        return
    prefix = f"{path}." if path else ""
    for resource in module.get("resources", []) or []:
        if not isinstance(resource, dict) or resource.get("mode") != "managed":
            continue
        own = f"{prefix}{resource.get('address')}"
        # The arguments' names are the keys of ``expressions``, whatever they are called; only what each holds is read.
        arguments = resource.get("expressions")
        for ref in (
            ref
            for expression in (arguments.values() if isinstance(arguments, dict) else ())
            for ref in _references(expression)
        ):
            parts = ref.split(".")
            if len(parts) >= 2 and not ref.startswith(("var.", "local.", "module.", "data.", "each.", "count.")):
                referred = f"{prefix}{parts[0]}.{parts[1]}"
                if referred != own:
                    yield own, referred
    for name, call in (module.get("module_calls", {}) or {}).items():
        if isinstance(call, dict):
            yield from _configured(call.get("module"), f"{prefix}module.{name}")


def _config_address(plan_address: str) -> tuple[str, str]:
    """A plan instance's address in the configuration (no instance keys), and its module instance with keys."""
    module, (kind, name) = split_address(plan_address)
    config = ".".join([*(step for step, _key in module), f"{kind}.{name}"])
    return config, ".".join(f"{step}{key}" for step, key in module)


def plan_configures(plan: object) -> Mapping[str, list[str]]:
    """For each managed resource instance of a Terraform plan (``terraform show -json``), the instances in the same
    module instance whose configuration refers to it, sorted."""
    if not isinstance(plan, dict):
        raise ValueError("is not a Terraform plan")
    configuration = plan.get("configuration")
    root = configuration.get("root_module") if isinstance(configuration, dict) else None
    pairs = set(_configured(root, ""))
    changes = plan.get("resource_changes")
    if not isinstance(changes, list):
        raise ValueError("is not a Terraform plan with a list of resource changes")
    instances: dict[tuple[str, str], list[str]] = {}
    for change in changes:
        address = change.get("address") if isinstance(change, dict) else None
        if isinstance(address, str) and change.get("mode") == "managed":
            instances.setdefault(_config_address(address), []).append(address)
    found: dict[str, set[str]] = {}
    for (config, module_instance), addresses in instances.items():
        for configuring, referred in pairs:
            if referred != config:
                continue
            for other in instances.get((configuring, module_instance), []):
                for address in addresses:
                    found.setdefault(address, set()).add(other)
    return MappingProxyType({address: sorted(others) for address, others in sorted(found.items())})


def plan_unknown_paths(after_unknown: Any) -> list[str]:
    """Every path a Terraform plan's ``after_unknown`` marks known only after the deployment, sorted, with ``/``
    between attribute names and list positions (``ingress/0/cidr_blocks``)."""
    found: list[str] = []

    def walk(node: Any, prefix: tuple[str, ...]) -> None:
        if node is True:
            found.append("/".join(prefix))
        elif isinstance(node, dict):
            for key, value in node.items():
                walk(value, (*prefix, str(key)))
        elif isinstance(node, list):
            for index, value in enumerate(node):
                walk(value, (*prefix, str(index)))

    walk(after_unknown, ())
    return sorted(path for path in found if path)


def plan_scope_entries(
    plan: dict[str, Any], left_out: frozenset[int], leaves_scope: Callable[[Mapping[str, Any]], bool]
) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """The unknown paths of each managed resource of ``plan``, by address, and the addresses in scope, by resource
    type. A resource at a position in ``left_out`` gives neither. A resource for which ``leaves_scope`` returns true is
    not in scope. A deposed object, an old copy the plan sets aside while it replaces a resource, shares the live
    resource's address, so only the live resource gives its unknown paths."""
    unknown: dict[str, list[str]] = {}
    in_scope: dict[str, list[str]] = {}
    for index, change in enumerate(plan["resource_changes"]):
        if not isinstance(change, dict) or change.get("mode") != "managed" or index in left_out:
            continue
        body = change["change"]
        if change.get("deposed") is None:
            unknown[change["address"]] = plan_unknown_paths(body.get("after_unknown"))
        if not leaves_scope(change):
            in_scope.setdefault(change["type"], []).append(change["address"])
    return unknown, in_scope
