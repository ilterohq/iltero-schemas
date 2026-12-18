"""Terraform, the first infrastructure-as-code (IaC) tool the contract supports.

A plan resource, the resources that refer to it, a deployment's apply and an
resource identities document carry a neutral core that every tool can fill, plus
``tool_data``: what only this tool says about them, keyed by ``tool``, and the
checks that hold it to the core. Another tool adds its own module and its
variant of each part, and changes none here.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING, Annotated, Any, Literal, NamedTuple

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.fields import Address, Count, Identifier
from iltero_schemas.models.common.redaction import MaybeRedacted, MaybeRedactedAddress
from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.models.iac.markers import ApplyLogIncomplete, OutcomeUnknown, StateNotRead

if TYPE_CHECKING:
    from iltero_schemas.models.iac.deployment import Apply

__all__ = [
    "ConfiguredModule",
    "DEPOSED_KEY",
    "DEPOSED_KEY_PATTERN",
    "DeposedDelete",
    "DeposedKey",
    "PLAN_NAMING_FIELDS",
    "REVIEWED_PROVIDER_SOURCES",
    "TYPES_THAT_MAKE_NO_OUTSIDE_OBJECT_WITHOUT_A_PROVISIONER",
    "TYPE_PREFIXES_THAT_MAKE_NO_OUTSIDE_OBJECT",
    "TerraformApplyData",
    "TerraformApplySummary",
    "TerraformIdentityData",
    "TerraformLogLines",
    "TerraformRelatedData",
    "TerraformResourceData",
    "check_deposed",
    "configured_address",
    "configured_modules",
    "configured_provisioners",
    "makes_no_outside_object",
    "provider_short_name",
]

# The fields of a Terraform plan's resource change that name the resource, by what each names: its address, its
# module's address, its type and its provider's source address.
PLAN_NAMING_FIELDS: Mapping[str, str] = MappingProxyType(
    {"address": "address", "module": "module_address", "type": "type", "provider": "provider_name"}
)


def provider_short_name(source: object) -> str | None:
    """The name an assertion targets a provider by, such as ``aws`` for ``registry.terraform.io/hashicorp/aws``; None
    for a source that is not a full address of a host, a namespace and a type, such as the bare ``aws`` an old
    Terraform wrote, since it does not say whose provider it is."""
    if not isinstance(source, str):
        return None
    parts = source.split("/")
    return parts[-1] if len(parts) == 3 and all(parts) else None


# The registries that publish Terraform's and OpenTofu's providers under the same namespaces.
_REGISTRIES = ("registry.terraform.io", "registry.opentofu.org")
# For each provider with a list of resource kinds, the sources whose resource types the kind table was reviewed
# against. A provider of the same short name at any other source, such as a fork, is still checked by the table, and its
# resources are counted as a gap, since the table may not describe it.
REVIEWED_PROVIDER_SOURCES: Mapping[str, frozenset[str]] = MappingProxyType(
    {"aws": frozenset(f"{registry}/hashicorp/aws" for registry in _REGISTRIES)}
)
# The start of the resource types that create no object outside the tool, by the exact source of their provider: a
# random value, a point in time. A resource of one of them makes nothing a check could find outside, so it is left out
# of scope.
TYPE_PREFIXES_THAT_MAKE_NO_OUTSIDE_OBJECT: Mapping[str, str] = MappingProxyType(
    {
        **{f"{registry}/hashicorp/random": "random_" for registry in _REGISTRIES},
        **{f"{registry}/hashicorp/time": "time_" for registry in _REGISTRIES},
    }
)
# The resource types that create no object outside the tool unless the configuration gives them a provisioner, which
# can run any command: by the exact source of their provider.
TYPES_THAT_MAKE_NO_OUTSIDE_OBJECT_WITHOUT_A_PROVISIONER: Mapping[str, str] = MappingProxyType(
    {
        **{f"{registry}/hashicorp/null": "null_resource" for registry in _REGISTRIES},
        "terraform.io/builtin/terraform": "terraform_data",
    }
)
# An index of an address: ``[0]``, or ``["key"]`` with its escapes.
_INDEX = re.compile(r'\[(?:"(?:[^"\\]|\\.)*"|[^\]]*)\]')


def configured_address(address: str) -> str:
    """``module.a["k"].aws_x.y[0]`` → ``module.a.aws_x.y``: the address as the configuration writes it.

    An index needs a closing bracket, so only the text up to the last one is searched: each opening bracket there has
    one after it, and the search takes time in proportion to the address's length.
    """
    end = address.rfind("]") + 1
    return _INDEX.sub("", address[:end]) + address[end:]


def _mapping(value: Any) -> dict[str, Any]:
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
        ConfiguredModule("", _mapping(_mapping(configuration).get("root_module")), ("configuration", "root_module"))
    ]
    while pending:
        found = pending.pop()
        modules.append(found)
        for name, call in _mapping(found.module.get("module_calls")).items():
            pending.append(
                ConfiguredModule(
                    f"{found.prefix}module.{name}.",
                    _mapping(_mapping(call).get("module")),
                    (*found.path, "module_calls", name, "module"),
                )
            )
    return modules


def configured_provisioners(plan: Any) -> Mapping[str, bool]:
    """Whether each resource the plan's configuration declares has a provisioner, by its configured address. A
    resource of a module the configuration leaves out is not listed."""
    provisioners: dict[str, bool] = {}
    for prefix, module, _path in configured_modules(_mapping(plan).get("configuration")):
        resources = module.get("resources")
        for resource in resources if isinstance(resources, list) else []:
            if isinstance(resource, dict) and isinstance(resource.get("address"), str):
                listed = resource.get("provisioners", [])
                provisioners[f"{prefix}{resource['address']}"] = not isinstance(listed, list) or bool(listed)
    return MappingProxyType(provisioners)


def makes_no_outside_object(*, source: str, resource_type: str, address: str, provisioners: Mapping[str, bool]) -> bool:
    """Whether a resource of ``resource_type``, from the provider at ``source``, at ``address``, creates no object
    outside the tool: a type that starts as ``TYPE_PREFIXES_THAT_MAKE_NO_OUTSIDE_OBJECT`` says, or one of
    ``TYPES_THAT_MAKE_NO_OUTSIDE_OBJECT_WITHOUT_A_PROVISIONER``, that the configuration declares with no provisioner
    (``provisioners``, from ``configured_provisioners``). Any resource can carry a provisioner, so one the configuration
    does not declare, or declares with a provisioner or a provisioner list of another shape, may run a command and
    stays in scope."""
    prefix = TYPE_PREFIXES_THAT_MAKE_NO_OUTSIDE_OBJECT.get(source)
    of_such_a_type = (prefix is not None and resource_type.startswith(prefix)) or (
        TYPES_THAT_MAKE_NO_OUTSIDE_OBJECT_WITHOUT_A_PROVISIONER.get(source) == resource_type
    )
    return of_such_a_type and provisioners.get(configured_address(address)) is False


# The key Terraform gives a deposed object: an old copy of a resource that a replacement set aside.
DEPOSED_KEY_PATTERN = r"^[0-9a-f]{8}$"
# The same shape, compiled once for every reader of a deposed key.
DEPOSED_KEY = re.compile(DEPOSED_KEY_PATTERN)
DeposedKey = Annotated[str, Field(pattern=DEPOSED_KEY_PATTERN)]


class TerraformResourceData(StrictModel):
    """What Terraform's plan says about a resource beyond the neutral core, as the plan wrote it."""

    tool: Literal["terraform"]
    """Always ``terraform``, which tells Terraform's own data about the resource apart from another tool's."""
    provider_source: Identifier
    """The provider's full source address, such as ``registry.terraform.io/hashicorp/aws``."""
    action_reason: MaybeRedacted | None
    """Why Terraform chose the action, such as ``replace_because_tainted``, or the redaction marker that stands for
    it; null when the plan gives no reason."""
    previous_address: MaybeRedactedAddress | None
    """The address the resource had before a ``moved`` block renamed it, or the redaction marker that stands for it;
    null when the plan names none."""
    importing: Any
    """The import block that brings an existing object under management, as the plan wrote it; null when the plan
    imports nothing for the resource."""
    replace_paths: Any
    """The attribute paths whose change forces a replacement, as the plan wrote them; null when the plan names
    none."""


class TerraformRelatedData(StrictModel):
    """How Terraform matched a related resource: to this instance of a ``count`` or ``for_each``, or to every one."""

    tool: Literal["terraform"]
    """Always ``terraform``, which tells Terraform's own data about the related resource apart from another
    tool's."""
    match: Literal["instance", "every_instance"]
    """How Terraform matched the related resource: ``instance``, to this one instance of a ``count`` or ``for_each``
    resource; ``every_instance``, to every instance."""


class TerraformApplySummary(StrictModel):
    """The counts Terraform reported when the apply ran to its end."""

    added: Annotated[int, Field(ge=0)]
    """How many objects Terraform reported it added."""
    changed: Annotated[int, Field(ge=0)]
    """How many objects Terraform reported it changed."""
    imported: Annotated[int, Field(ge=0)]
    """How many objects Terraform reported it imported into management."""
    removed: Annotated[int, Field(ge=0)]
    """How many objects Terraform reported it removed."""


class TerraformLogLines(StrictModel):
    """The lines of Terraform's apply log that could not be read as one of its messages."""

    other_output_lines: Count
    """How many lines of the apply log are not JSON and carry no mark of Terraform: output the pipeline mixed in, so
    nothing was lost."""
    damaged_messages: Count
    """How many lines of the apply log are not JSON but carry Terraform's mark: each a message of Terraform's own that
    was lost or damaged."""
    interrupted_operations: Count
    """How many operations the apply log shows starting and never ending: the log stopped, or their end was lost."""


class DeposedDelete(StrictModel):
    """The delete of a deposed object, which the state after the apply settles.

    Terraform's apply log names a deposed object's delete like any other delete at that address, and does not say which
    delete finished. So the state settles it: gone (``applied``), still there after its delete started (``errored``), or
    still there because its delete never started (``not_attempted``). When the log lost messages, a failed delete and
    one never started look the same, so the outcome of an object the state still holds is unknown, never
    ``not_attempted``. When the state was not read, every deposed object's outcome is the marker that the state was not
    read.
    """

    address: Address
    """The address of the resource that holds the deposed object, an old copy that a replacement set aside."""
    key: DeposedKey
    """The key Terraform gave the deposed object, eight lowercase hexadecimal digits."""
    outcome: Literal["applied", "errored", "not_attempted"] | OutcomeUnknown
    """What happened to the deposed object's delete, as the state after the apply settles it: ``applied``,
    ``errored`` or ``not_attempted``; an unknown marker when the log lost messages and the state still holds the
    object, or when the state was not read."""


class TerraformApplyData(StrictModel):
    """What only Terraform says about an apply: its counts, its log's unreadable lines, and its deposed objects."""

    tool: Literal["terraform"]
    """Always ``terraform``, which tells Terraform's own data about the apply apart from another tool's."""
    summary: TerraformApplySummary | ApplyLogIncomplete | None
    """The counts Terraform wrote at the end of the apply log when the apply ran to its end; null when the log reports
    an error, so Terraform wrote no counts; the incomplete-apply-log marker when the log holds neither its counts nor
    an error, so it was cut short."""
    errors_reported: Count
    """How many error diagnostics the apply log holds, each counted whether or not the record keeps it; a warning is
    not counted, nor a damaged line."""
    log_lines: TerraformLogLines
    """Counts of the lines of Terraform's apply log that could not be read as one of its messages."""
    deposed: Annotated[list[DeposedDelete], Field(max_length=MAX_RESOURCES)]
    """The deposed objects the apply names, each with what happened to its delete; sorted by address, then key, each
    once."""

    @model_validator(mode="after")
    def _each_deposed_object_once(self) -> TerraformApplyData:
        # An address holds no control character, so joining with NUL keeps the order of the addresses themselves.
        if not sorted_unique([f"{entry.address}\x00{entry.key}" for entry in self.deposed]):
            raise ValueError("deposed objects are sorted by address, then key, and named once")
        return self

    @property
    def ran(self) -> bool:
        """Whether the delete of a deposed object ran."""
        return any(entry.outcome in ("applied", "errored") for entry in self.deposed)

    @property
    def maybe_ran(self) -> bool:
        """Whether a deposed object's delete may have run: its outcome is unknown."""
        return any(isinstance(entry.outcome, OutcomeUnknown) for entry in self.deposed)

    @property
    def deposed_state_not_read(self) -> bool:
        """Whether a deposed object's delete is unknown for want of the state after the apply."""
        return any(isinstance(entry.outcome, StateNotRead) for entry in self.deposed)

    @property
    def outcome_unknown(self) -> bool:
        """Whether a value only Terraform reports is unknown: a summary the log lost, or a deposed object's outcome."""
        return isinstance(self.summary, ApplyLogIncomplete) or self.maybe_ran

    @property
    def deposed_addresses(self) -> list[str]:
        """The address of each deposed object the apply names, once per object."""
        return [entry.address for entry in self.deposed]

    @property
    def lost_messages(self) -> bool:
        """Whether the log lost messages: a line it could not read, an operation it saw start and never end, or its
        end, when it holds neither its counts nor an error."""
        lines = self.log_lines
        cut = isinstance(self.summary, ApplyLogIncomplete)
        return bool(lines.damaged_messages or lines.interrupted_operations) or cut

    @property
    def destroyed(self) -> int:
        """How many deposed objects the apply destroyed."""
        return sum(entry.outcome == "applied" for entry in self.deposed)

    def check(self, apply: Apply) -> None:
        """Raise ``ValueError`` unless what Terraform says agrees with the apply's changes."""
        if len(apply.changes) + len(self.deposed) > MAX_RESOURCES:
            raise ValueError(f"an apply holds at most {MAX_RESOURCES} changes and deposed objects together")
        # A change that needs no operation is unknown without the state for want of it, not for anything the log lost.
        # Where an address also holds deposed objects, the log names each delete there alike, so without the state
        # nothing shows which delete was the current object's, even in a log that lost nothing.
        shared = {entry.address for entry in self.deposed} if not apply.state_read else set()
        left_to_the_state = apply.outcomes_from == "apply_log_and_state" or any(
            change.outcome_from == "none"
            and change.required
            and not (change.address in shared and "delete" in change.required)
            for change in apply.changes
        )
        if self.summary is None and not self.errors_reported:
            raise ValueError("an apply log that holds neither its counts nor an error was cut: its summary is unknown")
        if self.summary is not None and self.errors_reported:
            raise ValueError("an apply log that reports an error holds no counts: its summary is null")
        if left_to_the_state and not self.lost_messages:
            raise ValueError("only a log that lost messages leaves a change to the state or unknown")
        if self.lost_messages and any(entry.outcome == "not_attempted" for entry in self.deposed):
            raise ValueError(
                "a log that lost messages never shows that a deposed object's delete was not attempted: it is unknown"
            )
        if not apply.state_read and any(not isinstance(entry.outcome, StateNotRead) for entry in self.deposed):
            raise ValueError("with the state not read, every deposed object's delete is unknown")
        if isinstance(self.summary, TerraformApplySummary):
            self._check_summary(apply, self.summary)

    def _check_summary(self, apply: Apply, summary: TerraformApplySummary) -> None:
        """Terraform reports its counts only when the apply ran to its end, and they are the changes' own.

        Terraform counts the operations it ran by address. So a deposed object's delete is counted when it
        is the only one at its address, and may be lost behind another change there. Its count of removed
        objects therefore lies between the current objects' deletes and those plus every deposed delete.
        """
        # A deposed object's delete the state was not there to settle may be any of the counted removals.
        not_read = sum(isinstance(entry.outcome, StateNotRead) for entry in self.deposed)
        outcomes = [
            change.outcome
            for change in apply.changes
            if change.required or not isinstance(change.outcome, StateNotRead)
        ] + [entry.outcome for entry in self.deposed if not isinstance(entry.outcome, StateNotRead)]
        if any(not isinstance(outcome, str) or outcome in ("errored", "not_attempted") for outcome in outcomes):
            raise ValueError("Terraform reports its counts only when every change was made")
        applied = [change for change in apply.changes if change.outcome == "applied"]
        expected = {
            "added": sum("create" in change.required for change in applied),
            "changed": sum("update" in change.required for change in applied),
            "imported": sum(change.imported for change in apply.changes),
        }
        removed = sum("delete" in change.required for change in applied)
        reported = summary.model_dump()
        if (
            reported.pop("removed") not in range(removed, removed + self.destroyed + not_read + 1)
            or reported != expected
        ):
            raise ValueError("the summary's counts are not what the changes show")


class TerraformIdentityData(StrictModel):
    """Deposed objects in a resource identities document: real cloud resources no resolved identity names."""

    tool: Literal["terraform"]
    """Always ``terraform``, which tells Terraform's own data about the identities apart from another tool's."""
    deposed_deleted: Annotated[int, Field(ge=0, le=MAX_RESOURCES)] | None
    """How many deposed objects the apply destroyed, the same count the apply gives; null when no applied plan was
    read."""
    deposed_remaining: Annotated[int, Field(ge=0, le=MAX_RESOURCES)]
    """How many deposed objects the state after the apply still holds."""


def check_deposed(identity: TerraformIdentityData, apply: TerraformApplyData) -> None:
    """Raise ``ValueError`` unless the identities count exactly the deposed objects the apply destroyed."""
    if identity.deposed_deleted != apply.destroyed:
        raise ValueError("the identities count exactly the deposed objects the apply destroyed")
