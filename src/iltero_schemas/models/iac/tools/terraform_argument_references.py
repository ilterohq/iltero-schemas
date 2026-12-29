"""The arguments of a planned resource whose expression refers to one attribute of one other planned resource.

A new database encrypted with a key the same plan creates shows ``kms_key_id`` as known only after the deployment: the
key has no address in the cloud yet. This module reads from the plan's configuration that the code refers to the key's
``arn`` there.

The plan lists, for each expression, the references it holds, not the expression itself. So an argument is read only
when its expression holds one reference, to one resource, and nothing else the plan names. A variable beside it, such
as in ``var.own_key ? aws_kms_key.a.arn : null``, gives nothing: the variable can choose null, and a provider that has
a value of its own for the argument then shows it as unknown too. One other reference is allowed, ``count.index`` or
``each.key`` right behind a resource with no attribute, which is how the plan writes ``aws_kms_key.many[count.index]``.
A reference that goes through the inputs and outputs of modules is followed under the same rule.

What the plan does not show: which function, condition or comparison the expression holds, or which text stands around
the reference. Each can change the value or drop it, and the reference may stand only in a condition.

Read the plan as the tool wrote it. In a plan Iltero kept, a sensitive input or output of a module is hidden, so an
argument that goes through one is not read.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from typing import Any, NamedTuple

from iltero_schemas.models.common.fields import IDENTIFIER_MAX_LENGTH, Action
from iltero_schemas.models.common.redaction import is_redaction_marker, is_unknown_marker
from iltero_schemas.models.common.size_limits import ADDRESS_MAX_LENGTH
from iltero_schemas.models.iac.tools.terraform import MAX_ARGUMENTS_THAT_REFER_TO_A_RESOURCE, TerraformResourceData
from iltero_schemas.models.iac.tools.terraform_configuration import (
    ConfiguredModule,
    as_mapping,
    configured_address,
    configured_modules,
)

__all__ = [
    "ConfiguredReferences",
    "arguments_that_refer_to_a_resource",
    "check_arguments_that_refer_to_a_resource",
]

# The references that pick one instance of a repeated resource, when they stand right behind it.
_PICKS_AN_INSTANCE = ("count.index", "each.key")
# What the plan does to a resource that has planned values, which an argument that is not known yet needs.
_HAS_PLANNED_VALUES: frozenset[Action] = frozenset({"create", "replace", "update"})


class _Source(NamedTuple):
    """The one attribute of one resource an expression refers to; ``attribute`` is None when the plan does not show
    it."""

    configured_address: str
    resource_type: str
    attribute: str | None


class _Written(NamedTuple):
    """An expression, and the prefix of the module it is written in."""

    prefix: str
    expression: Any


class _UnclearError(Exception):
    """The configuration does not show that the expression refers to one resource and nothing else."""


def _whole_references(expression: Any) -> list[str]:
    """The references of an expression as the code writes them. The tool lists each one with its shorter forms behind
    it (``aws_kms_key.a.arn``, then ``aws_kms_key.a``), and those are left out here. The shorter forms of an output of
    a repeated module end with the module's instance (``module.m["a"]``), so a bare ``module.m`` behind them is another
    reference. An expression with any other key is not read: beside a ``constant_value`` the references do not count,
    and a redaction marker hides them."""
    if not isinstance(expression, dict) or expression.keys() != {"references"}:
        raise _UnclearError
    listed = expression.get("references")
    if not isinstance(listed, list) or not all(isinstance(each, str) for each in listed):
        raise _UnclearError
    whole: list[str] = []
    last = ""
    for each in listed:
        indexed = last.startswith(f"{each}[") and not each.startswith("module.")
        if not indexed and not last.startswith(f"{each}."):
            whole.append(each)
        last = each
    return whole


def _split(reference: str, parts: int) -> tuple[list[str], str]:
    """The first ``parts`` names of a reference, and what follows the last one, which starts with a dot or a bracket.
    The instance key of a name before the last, such as that of a repeated module, is left out."""
    names: list[str] = []
    rest = f".{reference}"
    for _ in range(parts):
        rest = _without_an_index(rest)
        if not rest.startswith("."):
            raise _UnclearError
        rest = rest[1:]
        end = min((at for at in (rest.find("."), rest.find("[")) if at >= 0), default=len(rest))
        names.append(rest[:end])
        rest = rest[end:]
    if not all(names):
        raise _UnclearError
    return names, rest


def _without_an_index(text: str) -> str:
    return text[_end_of_index(text) :] if text.startswith("[") else text


def _end_of_index(text: str) -> int:
    """Where the index ``text`` starts with ends: after the closing bracket that is in no quoted key."""
    quoted = escaped = False
    for at, character in enumerate(text):
        if escaped:
            escaped = False
        elif quoted and character == "\\":
            escaped = True
        elif character == '"':
            quoted = not quoted
        elif character == "]" and not quoted:
            return at + 1
    raise _UnclearError


class ConfiguredReferences:
    """What the expressions of a plan's configuration refer to. Each expression is read once, however many instances
    its resource or module has."""

    def __init__(self, plan: Any) -> None:
        document = as_mapping(plan)
        self._modules: dict[str, ConfiguredModule] = {
            each.prefix: each for each in configured_modules(document.get("configuration"))
        }
        # The attributes of each planned resource with a value known only after the deployment, by configured address.
        self._unknown: dict[str, set[str]] = {}
        for entry in _entries(document.get("resource_changes")):
            if isinstance(entry.get("address"), str) and entry.get("mode") == "managed":
                flags = as_mapping(as_mapping(entry.get("change")).get("after_unknown"))
                names = self._unknown.setdefault(configured_address(entry["address"]), set())
                names.update(name for name, flag in flags.items() if name not in names and _holds_true(flag))
        self._resources: dict[str, tuple[str, dict[str, Any]]] = {}
        for prefix, found in self._modules.items():
            for resource in _entries(found.module.get("resources")):
                if isinstance(resource.get("address"), str) and resource.get("mode") == "managed":
                    self._resources[f"{prefix}{resource['address']}"] = (prefix, resource)
        # What each expression refers to, by where it stands; None for one that does not show one resource.
        self._read: dict[tuple[str, ...], _Source | None] = {}

    def arguments_of(self, address: str) -> dict[str, Any]:
        """The arguments the code gives the planned resource at ``address``; empty when the configuration does not list
        it."""
        found = self._resources.get(configured_address(address))
        return {} if found is None else as_mapping(found[1].get("expressions"))

    def source_of(self, address: str, argument: str, expression: Any) -> _Source | None:
        """The one resource attribute ``expression``, which the code gives ``argument`` of the resource at ``address``,
        refers to; None when the configuration does not show that it refers to one, and to nothing else."""
        configured = configured_address(address)
        place: tuple[str, ...] = ("argument", configured, argument)
        written = _Written(self._resources[configured][0], expression)
        passed: list[tuple[str, ...]] = []
        found: _Source | None = None
        # From one module input or output to the next. Each is entered in ``_read`` first, so a value that leads back
        # to itself ends here too.
        while place not in self._read:
            self._read[place] = None
            passed.append(place)
            try:
                step = self._step(written)
            except _UnclearError:
                break
            if isinstance(step, _Source):
                found = step
                break
            place, written = step
        else:
            found = self._read[place]
        for each in passed:
            self._read[each] = found
        return found

    def _step(self, written: _Written) -> _Source | tuple[tuple[str, ...], _Written]:
        """The resource attribute an expression refers to, or the module input or output it passes on: its place, and
        the expression that gives it."""
        reference, *others = _whole_references(written.expression) or [""]
        first = reference.partition(".")[0]
        if first not in ("var", "module"):
            return self._resource(written.prefix, reference, others)
        parts = 2 if first == "var" else 3
        names, rest = _split(reference, parts)
        # With another reference beside it, or only a part of the value taken, it is not followed.
        if others or rest:
            raise _UnclearError
        if first == "var":
            return ("input", written.prefix, names[1]), self._input(written.prefix, names[1])
        prefix = f"{written.prefix}module.{names[1]}."
        output = as_mapping(as_mapping(self._module(prefix).get("outputs")).get(names[2]))
        return ("output", prefix, names[2]), _Written(prefix, output.get("expression"))

    def _resource(self, prefix: str, reference: str, others: Sequence[str]) -> _Source:
        (resource_type, name), rest = _split(reference, 2)
        address = f"{prefix}{resource_type}.{name}"
        attribute = _without_an_index(rest).removeprefix(".")
        if others and (rest or len(others) > 1 or others[0] not in _PICKS_AN_INSTANCE):
            raise _UnclearError
        unknown = self._unknown.get(address)
        # A value the plan shows is no reason for the argument to be unknown, so the unknown value is another one.
        if address not in self._resources or not unknown:
            raise _UnclearError
        if attribute and attribute.partition(".")[0].partition("[")[0] not in unknown:
            raise _UnclearError
        return _Source(address, resource_type, attribute or None)

    def _input(self, prefix: str, name: str) -> _Written:
        """What the module at ``prefix`` is given for its variable ``name``. A variable of the root module, and one
        left to its default, has a value the plan knows."""
        if not prefix:
            raise _UnclearError
        before, _, call = prefix[:-1].rpartition("module.")
        calls = as_mapping(self._module(before).get("module_calls"))
        return _Written(before, as_mapping(as_mapping(calls.get(call)).get("expressions")).get(name))

    def _module(self, prefix: str) -> dict[str, Any]:
        found = self._modules.get(prefix)
        if found is None:
            raise _UnclearError
        return found.module


def _entries(value: Any) -> list[dict[str, Any]]:
    return [each for each in value if isinstance(each, dict)] if isinstance(value, list) else []


def _holds_true(flag: Any) -> bool:
    """Whether a value, or any part of it, is flagged as unknown."""
    left = [flag]
    while left:
        each = left.pop()
        if each is True:
            return True
        left.extend(each.values() if isinstance(each, dict) else each if isinstance(each, list) else ())
    return False


def _unknown_arguments(
    given: Mapping[str, Any], after: Any, unknown: Any, path: tuple[str, ...] = ()
) -> Iterator[tuple[str, Any]]:
    """Each argument the code gives whose whole planned value is unknown, by its full path, with its expression. An
    argument inside a block is given only when the code and the plan each hold that block once."""
    after, unknown = as_mapping(after), as_mapping(unknown)
    for name, value in given.items():
        if isinstance(value, dict) and ("references" in value or "constant_value" in value or not value):
            if unknown.get(name) is True:
                yield ".".join((*path, name)), value
            continue
        # A block is a list of its repetitions, or one object when its type allows only one.
        written = value if isinstance(value, list) else [value]
        planned, flags = after.get(name), unknown.get(name)
        if isinstance(planned, list) and isinstance(flags, list):
            if len(planned) != 1 or len(flags) != 1:
                continue
            planned, flags = planned[0], flags[0]
        if len(written) == 1 and isinstance(written[0], dict) and isinstance(planned, dict):
            yield from _unknown_arguments(written[0], planned, flags, (*path, name))


def arguments_that_refer_to_a_resource(
    entry: Mapping[str, Any], configured: ConfiguredReferences
) -> list[dict[str, str | None]]:
    """The arguments of the resource ``entry``, one of the plan's ``resource_changes``, that refer to one attribute of
    one other planned resource and to nothing else, sorted by argument, as the field of the same name in
    ``TerraformResourceData`` holds them. ``configured`` is read from the same plan. Empty for a resource the plan does
    not create, replace or change, and for one the configuration does not list. One with a name longer than the contract
    allows is left out. At most ``MAX_ARGUMENTS_THAT_REFER_TO_A_RESOURCE`` are given, the first ones."""
    address, change = entry.get("address"), as_mapping(entry.get("change"))
    actions = change.get("actions")
    if not isinstance(address, str) or not isinstance(actions, list):
        return []
    if "create" not in actions and "update" not in actions:
        return []
    values: list[dict[str, str | None]] = []
    given = configured.arguments_of(address)
    for argument, expression in _unknown_arguments(given, change.get("after"), change.get("after_unknown")):
        source = configured.source_of(address, argument, expression)
        if source is None or len(source.configured_address) > ADDRESS_MAX_LENGTH:
            continue
        if max(map(len, (argument, source.resource_type, source.attribute or ""))) <= IDENTIFIER_MAX_LENGTH:
            values.append({"argument": argument, **source._asdict()})
    return sorted(values, key=lambda each: str(each["argument"]))[:MAX_ARGUMENTS_THAT_REFER_TO_A_RESOURCE]


def check_arguments_that_refer_to_a_resource(data: TerraformResourceData, action: Action, after: Any) -> None:
    """Raise ``ValueError`` unless the plan creates, replaces or changes the resource and shows no value for each
    argument ``data`` lists as referring to another resource."""
    for value in data.arguments_that_refer_to_a_resource:
        if action not in _HAS_PLANNED_VALUES:
            raise ValueError(
                "a resource lists an argument that refers to another resource, but the plan does not create, replace "
                "or change the resource"
            )
        # Of an argument whose name is hidden, only that the plan makes or changes its resource can be checked.
        if isinstance(value.argument, str) and not _is_planned_unknown(after, value.argument.split(".")):
            raise ValueError(
                "an argument that refers to another resource is listed only when its whole planned value is known "
                "only after the deployment"
            )


def _is_planned_unknown(after: Any, path: Sequence[str]) -> bool:
    """Whether the planned value at ``path``, through blocks the plan holds once, is the unknown marker. A hidden block
    around it cannot be read, so it is not held against the argument."""
    for name in path:
        if isinstance(after, list) and len(after) == 1:
            after = after[0]
        if is_redaction_marker(after):
            return True
        after = as_mapping(after).get(name)
    return is_unknown_marker(after)
